use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use futures_util::StreamExt;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use lite_plus_agent::cmd::flags::{self, Config};
use lite_plus_agent::monitoring;
use lite_plus_agent::monitoring::netstatic::{
    self, NetStatic, NetStaticConfig, TrafficData,
};
use lite_plus_agent::monitoring::unit::cpu::{calc_windows_cpu_sample, parse_freebsd_cp_time};
use lite_plus_agent::monitoring::unit::disk::{CountedDisk, DiskDevice, DiskPartition};
use lite_plus_agent::monitoring::unit::gpu::{
    format_gpu_name_list, parse_nvidia_smi_xml, parse_rocm_smi_json,
};
use lite_plus_agent::monitoring::unit::ip::{
    self, extract_ipv4, extract_ipv6, merge_public_ip, public_ip_cache_duration,
    public_ip_cache_duration_for_stacks, stacks_from_local_addrs, PublicIpPair,
};
use lite_plus_agent::monitoring::unit::mem::{
    calc_mem_htop_like, parse_freebsd_swapinfo, parse_macos_swapusage, parse_proc_meminfo,
};
use lite_plus_agent::monitoring::unit::net::{
    connections_count, connections_count_with_proc_fallback, get_network_speed_fallback,
    network_speed, parse_bsd_netstat_ibn, parse_nics, parse_proc_net_dev, should_include,
};
use lite_plus_agent::monitoring::unit::uptime::{parse_proc_uptime, uptime_from_path};
use lite_plus_agent::monitoring::unit::virtualization::parse_cgroup_for_container;
use lite_plus_agent::monitoring::unit::{
    self, TtlCache, COMPLETE_PUBLIC_IP_TTL, INCOMPLETE_PUBLIC_IP_TTL,
};
use lite_plus_agent::protocol::v2;
use lite_plus_agent::runtimeconfig;
use lite_plus_agent::server::ping::{
    http_ping, latency_milliseconds, new_ping_task, tcp_ping, HTTP_PING_USER_AGENT,
};
use lite_plus_agent::server::route::{
    build_icmp_echo_packet, icmp_strip_ipv4_header, match_ipv4_route_reply,
    match_ipv6_route_reply, resolve_route_target, resolve_route_target_async,
    route_resolved_target, route_target_reached, run_route_probe_partial_with,
    run_route_probe_with,
};
use lite_plus_agent::ws::{SafeConn, WsStream};

#[test]
fn test_ttl_cache_behaviors() {
    let cache = TtlCache::<i32>::new();
    let mut loads = 0;
    let first = cache
        .get_err(Duration::from_secs(60), "k", || {
            loads += 1;
            Ok(loads)
        })
        .unwrap();
    let second = cache
        .get_err(Duration::from_secs(60), "k", || {
            loads += 1;
            Ok(loads)
        })
        .unwrap();
    assert_eq!(first, 1);
    assert_eq!(second, 1);
    assert_eq!(loads, 1);

    // Key change reloads.
    let key_b = cache
        .get_err(Duration::from_secs(60), "b", || {
            loads += 1;
            Ok(99)
        })
        .unwrap();
    assert_eq!(key_b, 99);
    assert_eq!(loads, 2);

    // Expired entry reloads.
    let exp_cache = TtlCache::<i32>::new();
    let mut exp_loads = 0;
    let _ = exp_cache.get_err(Duration::from_millis(5), "", || {
        exp_loads += 1;
        Ok(1)
    });
    std::thread::sleep(Duration::from_millis(20));
    let res = exp_cache.get_err(Duration::from_millis(5), "", || {
        exp_loads += 1;
        Err("reloaded error".to_string())
    });
    assert!(res.is_err());
    assert_eq!(exp_loads, 2);

    // Zero TTL is sticky.
    let sticky = TtlCache::<i32>::new();
    let mut sticky_loads = 0;
    let _ = sticky.get_err(Duration::ZERO, "", || {
        sticky_loads += 1;
        Ok(7)
    });
    let got = sticky
        .get_err(Duration::ZERO, "", || {
            sticky_loads += 1;
            Ok(8)
        })
        .unwrap();
    assert_eq!(got, 7);
    assert_eq!(sticky_loads, 1);
}

#[test]
fn test_ip_cache_helpers_and_custom_ip() {
    let prev = flags::global();
    ip::reset_ip_caches_for_test();
    flags::set_global(Config {
        get_ip_addr_from_nic: false,
        custom_ipv4: "203.0.113.9".into(),
        custom_ipv6: "2001:db8::9".into(),
        ..Config::default()
    });
    let (v4, v6, err) = unit::get_ip_address();
    assert!(err.is_none());
    assert_eq!(v4, "203.0.113.9");
    assert_eq!(v6, "2001:db8::9");
    flags::set_global(prev);
    ip::reset_ip_caches_for_test();

    // Missing stack & family cache TTLs.
    assert_eq!(
        public_ip_cache_duration_for_stacks(
            &PublicIpPair {
                v4: "203.0.113.9".into(),
                v6: String::new()
            },
            true,
            false
        ),
        COMPLETE_PUBLIC_IP_TTL
    );
    assert_eq!(
        public_ip_cache_duration_for_stacks(
            &PublicIpPair {
                v4: "203.0.113.9".into(),
                v6: String::new()
            },
            true,
            true
        ),
        INCOMPLETE_PUBLIC_IP_TTL
    );
    assert_eq!(
        public_ip_cache_duration(&PublicIpPair {
            v4: "203.0.113.9".into(),
            v6: String::new()
        }),
        INCOMPLETE_PUBLIC_IP_TTL
    );
    assert_eq!(
        public_ip_cache_duration(&PublicIpPair {
            v4: String::new(),
            v6: "2001:db8::9".into()
        }),
        INCOMPLETE_PUBLIC_IP_TTL
    );
    assert_eq!(
        public_ip_cache_duration(&PublicIpPair {
            v4: "203.0.113.9".into(),
            v6: "2001:db8::9".into()
        }),
        COMPLETE_PUBLIC_IP_TTL
    );
    assert!(INCOMPLETE_PUBLIC_IP_TTL < Duration::from_secs(60));

    // Merge keeps last good family on miss.
    let merged = merge_public_ip(
        PublicIpPair {
            v4: "203.0.113.9".into(),
            v6: "2001:db8::9".into(),
        },
        PublicIpPair {
            v4: "203.0.113.10".into(),
            v6: String::new(),
        },
    );
    assert_eq!(merged.v4, "203.0.113.10");
    assert_eq!(merged.v6, "2001:db8::9");

    // Local stack inspection skips loopback and link-local.
    assert_eq!(
        stacks_from_local_addrs(&[
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            "fe80::1".parse().unwrap(),
        ]),
        (false, false)
    );
    assert_eq!(
        stacks_from_local_addrs(&[
            "203.0.113.9".parse().unwrap(),
            "2001:db8::9".parse().unwrap(),
        ]),
        (true, true)
    );

    assert_eq!(
        extract_ipv4("fl=1\nip=198.51.100.42\nts=1").as_deref(),
        Some("198.51.100.42")
    );
    assert_eq!(
        extract_ipv6(r#"{"ip":"2001:db8::42"}"#).as_deref(),
        Some("2001:db8::42")
    );
}

#[test]
fn test_host_identity_cpu_mem_uptime_process_virt_and_report() {
    unit::reset_host_caches_for_test();
    let os1 = unit::cached_os_name();
    let os2 = unit::cached_os_name();
    assert!(!os1.is_empty() && os1 == os2);
    let k1 = unit::cached_kernel_version();
    let k2 = unit::cached_kernel_version();
    assert!(!k1.is_empty() && k1 == k2);

    let cpu1 = unit::cpu_static_info();
    let cpu2 = unit::cpu_static_info();
    assert_eq!(cpu1.cpu_name, cpu2.cpu_name);
    assert_eq!(cpu1.cpu_cores, cpu2.cpu_cores);
    assert!(cpu1.cpu_cores >= 1);

    assert!(unit::process_count() >= 1);
    assert!(!unit::virtualized().is_empty());

    // /proc/meminfo & htoplike formula.
    let meminfo = parse_proc_meminfo(
        "MemTotal:        8000000 kB\n\
         MemFree:         2000000 kB\n\
         MemAvailable:    4500000 kB\n\
         Buffers:          500000 kB\n\
         Cached:          1500000 kB\n\
         Shmem:            100000 kB\n\
         SReclaimable:     500000 kB\n",
    );
    let htop = calc_mem_htop_like(&meminfo);
    assert_eq!(htop.mode, "htoplike");
    assert_eq!(htop.total, 8_000_000 * 1024);
    // used = (8000000 - (2000000+1500000+500000+500000) + 100000) * 1024 = 3600000 * 1024
    assert_eq!(htop.used, 3_600_000 * 1024);

    // parse_proc_uptime & fallback.
    assert_eq!(parse_proc_uptime("1359.82 1359.82\n"), Some(1359));
    assert_eq!(parse_proc_uptime("0.50 0.10"), Some(0));
    assert_eq!(parse_proc_uptime(""), None);
    assert_eq!(parse_proc_uptime("abc 1"), None);
    assert_eq!(parse_proc_uptime("-1 2"), None);

    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("uptime");
    fs::write(&p, "1359.82 1359.82\n").unwrap();
    assert_eq!(uptime_from_path(&p).unwrap(), 1359);
    let missing = dir.path().join("missing");
    let fb = uptime_from_path(&missing).unwrap();
    assert_ne!(fb, 1359);

    // Container cgroup detection.
    assert_eq!(
        parse_cgroup_for_container(
            "0::/system.slice/docker-0123456789abcdef0123456789abcdef.scope\n"
        ),
        "docker"
    );
    assert_eq!(
        parse_cgroup_for_container("0::/machine.slice/libpod-abcdef0123456789.scope\n"),
        "podman"
    );
    assert_eq!(
        parse_cgroup_for_container(
            "0::/kubepods.slice/kubepods-burstable-pod12345678-1234-1234-1234-1234567890ab.slice\n"
        ),
        "kubernetes"
    );
    assert_eq!(
        parse_cgroup_for_container("0::/lxc/myct\n"),
        "lxc"
    );

    // generate_report produces valid JSON with all expected v2 keys.
    let report_bytes = monitoring::generate_report();
    let v: Value = serde_json::from_slice(&report_bytes).unwrap();
    assert!(v["cpu"]["usage"].as_f64().unwrap() >= 0.001);
    assert!(v["ram"]["total"].is_u64());
    assert!(v["swap"]["total"].is_u64());
    assert!(v["disk"]["total"].is_u64());
    assert!(v["network"]["totalUp"].is_u64());
    assert!(v["network"]["totalDown"].is_u64());
    assert!(v["connections"]["tcp"].is_i64());
    assert!(v["connections"]["udp"].is_i64());
    assert!(v["uptime"].is_u64());
    assert!(v["process"].as_i64().unwrap() >= 1);
    assert!(v["message"].is_string());
}

fn device_totals(samples: &[CountedDisk]) -> (u64, u64) {
    let mut dev = DiskDevice::new();
    for s in samples {
        dev.add(s.clone());
    }
    dev.totals()
}

#[test]
fn test_disk_device_merge_and_physical_filters() {
    let mk = |total, used, subvol: &str, quota| CountedDisk {
        total,
        used,
        subvol: subvol.to_string(),
        quota,
    };

    // Larger total wins regardless of order.
    assert_eq!(
        device_totals(&[mk(80, 70, "", false), mk(100, 40, "", false)]),
        (100, 40)
    );
    assert_eq!(
        device_totals(&[mk(100, 40, "", false), mk(80, 70, "", false)]),
        (100, 40)
    );

    // Equal total keeps earlier sample.
    assert_eq!(
        device_totals(&[mk(100, 1, "1", false), mk(100, 99, "2", false)]),
        (100, 1)
    );
    assert_eq!(
        device_totals(&[mk(100, 99, "2", false), mk(100, 1, "1", false)]),
        (100, 99)
    );

    // Same subvol prefers quota over pool.
    let quota = mk(1, 0, "256", true);
    let pool = mk(160, 9, "256", false);
    assert_eq!(device_totals(&[pool.clone(), quota.clone()]), (1, 0));
    assert_eq!(device_totals(&[quota.clone(), pool]), (1, 0));

    // Different subvolume without quota keeps pool.
    let pool5 = mk(160, 9, "5", false);
    assert_eq!(device_totals(&[pool5.clone(), quota.clone()]), (160, 9));
    assert_eq!(device_totals(&[quota, pool5]), (160, 9));

    // Different quotas keep larger one (never summed).
    assert_eq!(
        device_totals(&[mk(10, 1, "10", true), mk(50, 2, "11", true)]),
        (50, 2)
    );

    // Same subvolume keeps tighter quota.
    assert_eq!(
        device_totals(&[mk(100, 10, "5", true), mk(40, 8, "5", true)]),
        (40, 8)
    );
    assert_eq!(
        device_totals(&[mk(40, 8, "5", true), mk(100, 10, "5", true)]),
        (40, 8)
    );

    // All 6 permutations of unlimited subvol + quota subvol preserve pool.
    let pool_a = mk(160, 9, "256", false);
    let pool_b = mk(160, 9, "5", false);
    let quota_a = mk(1, 0, "256", true);
    for order in [
        vec![pool_a.clone(), pool_b.clone(), quota_a.clone()],
        vec![pool_a.clone(), quota_a.clone(), pool_b.clone()],
        vec![pool_b.clone(), pool_a.clone(), quota_a.clone()],
        vec![pool_b.clone(), quota_a.clone(), pool_a.clone()],
        vec![quota_a.clone(), pool_a.clone(), pool_b.clone()],
        vec![quota_a, pool_b, pool_a],
    ] {
        assert_eq!(device_totals(&order), (160, 9));
    }

    // Physical disk filter checks.
    assert!(unit::disk::is_physical_disk(&DiskPartition {
        device: "/dev/loop0".into(),
        mountpoint: "/".into(),
        fstype: "overlay".into(),
        opts: vec![],
    }));
    assert!(unit::disk::is_physical_disk(&DiskPartition {
        device: "/dev/sda2".into(),
        mountpoint: "/mnt/ntfs".into(),
        fstype: "fuseblk".into(),
        opts: vec![],
    }));
    assert!(!unit::disk::is_physical_disk(&DiskPartition {
        device: "tmpfs".into(),
        mountpoint: "/run".into(),
        fstype: "tmpfs".into(),
        opts: vec![],
    }));
    assert!(!unit::disk::is_physical_disk(&DiskPartition {
        device: "/dev/loop1".into(),
        mountpoint: "/snap/core".into(),
        fstype: "squashfs".into(),
        opts: vec![],
    }));

    let d = unit::disk();
    assert!(!(d.total == 0 && d.used != 0));
}

#[cfg(target_os = "linux")]
#[test]
fn test_btrfs_qgroup_probe_linux() {
    use lite_plus_agent::monitoring::unit::disk_btrfs::{parse_dev_num, BtrfsProbe};

    const EXAMPLE_ROOT: &str = "100 50 0:60 /containers/EXAMPLE/rootfs / rw,relatime,idmapped shared:11 master:12 - btrfs /dev/loop0 rw,discard=async,space_cache=v2,user_subvol_rm_allowed,subvolid=1234,subvol=/containers/EXAMPLE";

    let setup = |lines: &[&str],
                 devices: &[(&str, &str)],
                 blocks: &[(&str, &str)],
                 qgroups: &[(&str, &str, &[(&str, &str)])],
                 rdevs: Vec<(&str, &str)>|
     -> (tempfile::TempDir, BtrfsProbe) {
        let dir = tempfile::tempdir().unwrap();
        let mi = dir.path().join("mountinfo");
        let sysfs = dir.path().join("btrfs");
        let blk = dir.path().join("block");
        fs::write(&mi, lines.join("\n") + "\n").unwrap();
        for (fsid, name) in devices {
            let d = sysfs.join(fsid).join("devices");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join(name), "x").unwrap();
        }
        for (name, devnum) in blocks {
            let d = blk.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("dev"), format!("{devnum}\n")).unwrap();
        }
        for (fsid, id, files) in qgroups {
            let d = sysfs.join(fsid).join("qgroups").join(format!("0_{id}"));
            fs::create_dir_all(&d).unwrap();
            for (fname, val) in *files {
                fs::write(d.join(fname), format!("{val}\n")).unwrap();
            }
        }
        let rdev_map: HashMap<String, (u64, u64)> = rdevs
            .into_iter()
            .map(|(k, v)| (k.to_string(), parse_dev_num(v).unwrap()))
            .collect();
        let probe = BtrfsProbe::load_from(
            &mi,
            &sysfs,
            &blk,
            Box::new(move |src| rdev_map.get(src).copied()),
        );
        (dir, probe)
    };

    // 1. Container layout matches qgroup 0_1234.
    let (_d1, p1) = setup(
        &[
            EXAMPLE_ROOT,
            "101 100 0:61 / /dev rw,nosuid - tmpfs tmpfs rw,size=492k",
        ],
        &[("00000000-0000-4000-8000-000000000001", "loop0")],
        &[("loop0", "7:0")],
        &[(
            "00000000-0000-4000-8000-000000000001",
            "1234",
            &[
                ("referenced", "70000000"),
                ("exclusive", "40000000"),
                ("max_referenced", "1000000000"),
                ("max_exclusive", "0"),
                ("limit_flags", "1"),
            ],
        )],
        vec![],
    );
    assert_eq!(
        p1.apply("/", 160 << 30, 9 << 30),
        (1_000_000_000, 70_000_000, "1234".into(), true)
    );

    // 2. Ignores another filesystem with the same subvolid.
    let (_d2, p2) = setup(
        &[EXAMPLE_ROOT],
        &[
            ("11111111-1111-4111-8111-111111111111", "loop0"),
            ("22222222-2222-4222-8222-222222222222", "sda1"),
        ],
        &[],
        &[(
            "22222222-2222-4222-8222-222222222222",
            "1234",
            &[
                ("referenced", "5"),
                ("max_referenced", "100"),
                ("limit_flags", "1"),
            ],
        )],
        vec![],
    );
    assert_eq!(p2.apply("/", 1000, 500), (1000, 500, "1234".into(), false));

    // 3. Matches major:minor when source is /dev/disk/by-uuid/...
    let (_d3, p3) = setup(
        &["40 1 0:60 / / rw,relatime - btrfs /dev/disk/by-uuid/EXAMPLE rw,subvolid=5,subvol=/"],
        &[
            ("11111111-1111-4111-8111-111111111111", "sda1"),
            ("22222222-2222-4222-8222-222222222222", "sdb1"),
            ("22222222-2222-4222-8222-222222222222", "EXAMPLE"),
        ],
        &[("sda1", "8:1"), ("sdb1", "8:17")],
        &[
            (
                "11111111-1111-4111-8111-111111111111",
                "5",
                &[
                    ("referenced", "11"),
                    ("max_referenced", "200"),
                    ("limit_flags", "1"),
                ],
            ),
            (
                "22222222-2222-4222-8222-222222222222",
                "5",
                &[
                    ("referenced", "99"),
                    ("max_referenced", "900"),
                    ("limit_flags", "1"),
                ],
            ),
        ],
        vec![("/dev/disk/by-uuid/EXAMPLE", "8:1")],
    );
    assert_eq!(p3.apply("/", 5000, 1000), (200, 11, "5".into(), true));

    // 4. Single filesystem without devices dir still applies; explicit 0 limit accepted.
    let (_d4, p4) = setup(
        &[EXAMPLE_ROOT],
        &[],
        &[],
        &[(
            "33333333-3333-4333-8333-333333333333",
            "1234",
            &[
                ("referenced", "15"),
                ("max_referenced", "0"),
                ("limit_flags", "1"),
            ],
        )],
        vec![],
    );
    assert_eq!(p4.apply("/", 1000, 500), (0, 15, "1234".into(), true));

    // 5. Reserved limit_flags=4 falls back.
    let (_d5, p5) = setup(
        &[EXAMPLE_ROOT],
        &[("11111111-1111-4111-8111-111111111111", "loop0")],
        &[],
        &[(
            "11111111-1111-4111-8111-111111111111",
            "1234",
            &[
                ("referenced", "10"),
                ("max_referenced", "100"),
                ("limit_flags", "4"),
            ],
        )],
        vec![],
    );
    assert_eq!(p5.apply("/", 1000, 10), (1000, 10, "1234".into(), false));
}

#[test]
fn test_net_connections_filters_and_netstatic_reset_split() {
    let (tcp, udp) = connections_count().unwrap();
    assert!(tcp >= 0 && udp >= 0);

    // Combined proc + fallback error message.
    let empty = tempfile::tempdir().unwrap();
    let err = connections_count_with_proc_fallback(&empty.path().to_string_lossy(), || {
        Err("fallback unavailable".to_string())
    })
    .unwrap_err();
    assert!(err.contains("proc net fast path failed"));
    assert!(err.contains("no proc net files found"));
    assert!(err.contains("gopsutil fallback failed"));

    // parse_nics & should_include.
    assert!(parse_nics("").is_none());
    let parsed = parse_nics(" eth0 , wlan0 ").unwrap();
    assert!(parsed.contains("eth0") && parsed.contains("wlan0"));

    assert!(!should_include("lo", &None, &None));
    assert!(!should_include("docker0", &None, &None));
    assert!(should_include("eth0", &None, &None));
    let inc = Some(HashSet::from(["eth0".to_string()]));
    assert!(should_include("eth0", &inc, &None));
    assert!(!should_include("wlan0", &inc, &None));
    let lo_inc = Some(HashSet::from(["lo".to_string()]));
    assert!(!should_include("lo", &lo_inc, &None));
    let exc_wild = Some(HashSet::from(["tun*".to_string()]));
    assert!(!should_include("tun0", &None, &exc_wild));
    assert!(should_include("eth0", &None, &exc_wild));

    // /proc/net/dev parser.
    let dev_sample = "Inter-|   Receive                                                |  Transmit\n\
                      face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
                        lo: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n\
                      eth0: 123456 100 0 0 0 0 0 0 654321 200 0 0 0 0 0 0\n";
    let counters = parse_proc_net_dev(dev_sample);
    assert_eq!(counters.len(), 2);
    assert_eq!(counters[1].name, "eth0");
    assert_eq!(counters[1].bytes_recv, 123456);
    assert_eq!(counters[1].bytes_sent, 654321);

    let _ = get_network_speed_fallback(&None, &None).unwrap();
    let prev_rc = runtimeconfig::snapshot();
    runtimeconfig::set(runtimeconfig::State {
        month_rotate: 0,
        interval: 3.0,
        ..Default::default()
    });
    let _ = network_speed().unwrap();
    runtimeconfig::initialize(prev_rc);

    // netstatic: aggregate_by_reset splits flush across boundary & persists/reloads cleanly.
    let boundary = Utc.with_ymd_and_hms(2026, 9, 15, 12, 38, 12).unwrap().timestamp() as u64;
    let flush_ts = boundary + 108;
    let arr = vec![
        TrafficData { timestamp: boundary - 8 * 60, tx: 100, rx: 10 },
        TrafficData { timestamp: boundary - 2, tx: 50, rx: 5 },
        TrafficData { timestamp: boundary, tx: 7, rx: 1 },
        TrafficData { timestamp: flush_ts, tx: 3, rx: 2 },
    ];
    let split = netstatic::aggregate_by_reset(&arr, flush_ts, boundary);
    assert_eq!(split.len(), 2);
    assert_eq!(split[0], TrafficData { timestamp: boundary - 1, tx: 150, rx: 15 });
    assert_eq!(split[1], TrafficData { timestamp: flush_ts, tx: 10, rx: 3 });

    let single = netstatic::aggregate_by_reset(&arr, flush_ts, 0);
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].tx, 160);

    let dir = tempfile::tempdir().unwrap();
    let save_path = dir.path().join("net_static.json");
    netstatic::set_save_file_path_for_test(save_path.clone());
    netstatic::set_reset_clock(15, "12:38:12", "UTC");

    let mut cache = HashMap::new();
    cache.insert(
        "eth0".to_string(),
        vec![
            TrafficData { timestamp: boundary - 8 * 60, tx: 80, rx: 8 },
            TrafficData { timestamp: boundary - 12, tx: 20, rx: 2 },
            TrafficData { timestamp: boundary, tx: 5, rx: 1 },
            TrafficData { timestamp: flush_ts, tx: 15, rx: 3 },
        ],
    );
    netstatic::flush_and_save_cache_for_test(
        cache,
        NetStaticConfig {
            data_preserve_day: 400.0,
            ..Default::default()
        },
        flush_ts,
    )
    .unwrap();

    let after = netstatic::get_total_traffic_between(boundary, flush_ts).unwrap();
    assert_eq!(after["eth0"].tx, 20);
    assert_eq!(after["eth0"].rx, 4);

    let before = netstatic::get_total_traffic_between(boundary - 600, boundary - 1).unwrap();
    assert_eq!(before["eth0"].tx, 100);
    assert_eq!(before["eth0"].rx, 10);

    let persisted: NetStatic = serde_json::from_slice(&fs::read(&save_path).unwrap()).unwrap();
    assert_eq!(persisted.interfaces["eth0"].len(), 2);

    netstatic::reload_from_disk_for_test().unwrap();
    let after_reload = netstatic::get_total_traffic_between(boundary, flush_ts).unwrap();
    assert_eq!(after_reload["eth0"].tx, 20);

    netstatic::set_reset_clock(0, "", "");
    netstatic::set_save_file_path_for_test(netstatic::DEFAULT_SAVE_FILE_PATH.into());
}

#[test]
fn test_gpu_formatting_and_parsers() {
    assert_eq!(
        format_gpu_name_list(&[
            "NVIDIA GeForce RTX 4090".into(),
            "NVIDIA GeForce RTX 4090".into(),
            "AMD Radeon RX 7900 XTX".into(),
        ]),
        "NVIDIA GeForce RTX 4090 × 2, AMD Radeon RX 7900 XTX"
    );
    assert_eq!(format_gpu_name_list(&[]), "None");

    // nvidia-smi XML parser.
    let xml = r#"<nvidia_smi_log>
      <gpu id="00000000:01:00.0">
        <product_name>NVIDIA GeForce RTX 4090</product_name>
        <fb_memory_usage><total>24564 MiB</total><used>1024 MiB</used></fb_memory_usage>
        <utilization><gpu_util>37 %</gpu_util></utilization>
        <temperature><gpu_temp>62 C</gpu_temp></temperature>
      </gpu>
    </nvidia_smi_log>"#;
    let nv = parse_nvidia_smi_xml(xml).unwrap();
    assert_eq!(nv.len(), 1);
    assert_eq!(nv[0].name, "NVIDIA GeForce RTX 4090");
    assert_eq!(nv[0].memory_total, 24564 * 1024 * 1024);
    assert_eq!(nv[0].memory_used, 1024 * 1024 * 1024);
    assert_eq!(nv[0].utilization, 37.0);
    assert_eq!(nv[0].temperature, 62);

    // rocm-smi JSON parser.
    let rocm = r#"{"card0":{"Card series":"AMD Instinct MI250","GPU use (%)":"55","VRAM Total Memory (B)":"1073741824","VRAM Total Used Memory (B)":"268435456","Temperature (Sensor junction) (C)":"58"}}"#;
    let amd = parse_rocm_smi_json(rocm).unwrap();
    assert_eq!(amd.len(), 1);
    assert_eq!(amd[0].name, "AMD Instinct MI250");
    assert_eq!(amd[0].utilization, 55.0);
    assert_eq!(amd[0].memory_total, 1073741824);
    assert_eq!(amd[0].memory_used, 268435456);
    assert_eq!(amd[0].temperature, 58);

    #[cfg(target_os = "linux")]
    {
        use lite_plus_agent::monitoring::unit::gpu::{
            list_amd_sysfs_cards_from, parse_lspci_gpu_output,
        };
        let lspci = "00:02.0 VGA compatible controller: Red Hat, Inc. Virtio GPU (rev 01)\n\
                     01:00.0 3D controller: NVIDIA Corporation GA100 [A100 PCIe 40GB] (rev a1)\n";
        assert_eq!(
            parse_lspci_gpu_output(lspci),
            "NVIDIA Corporation GA100 [A100 PCIe 40GB]"
        );

        let root = tempfile::tempdir().unwrap();
        let dev0 = root.path().join("card0").join("device");
        fs::create_dir_all(dev0.join("hwmon").join("hwmon0")).unwrap();
        std::os::unix::fs::symlink("amdgpu", dev0.join("driver")).unwrap();
        fs::write(dev0.join("product_name"), "Phoenix\n").unwrap();
        fs::write(dev0.join("gpu_busy_percent"), "42\n").unwrap();
        fs::write(dev0.join("mem_info_vram_total"), "1073741824\n").unwrap();
        fs::write(dev0.join("mem_info_vram_used"), "268435456\n").unwrap();
        fs::write(dev0.join("hwmon/hwmon0/temp1_label"), "edge\n").unwrap();
        fs::write(dev0.join("hwmon/hwmon0/temp1_input"), "51000\n").unwrap();
        // Connector dir & non-amdgpu card must be ignored.
        fs::create_dir_all(root.path().join("card0-DP-1")).unwrap();
        let dev1 = root.path().join("card1").join("device");
        fs::create_dir_all(&dev1).unwrap();
        std::os::unix::fs::symlink("nvidia", dev1.join("driver")).unwrap();
        fs::write(dev1.join("gpu_busy_percent"), "99\n").unwrap();

        let cards = list_amd_sysfs_cards_from(root.path()).unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].name, "Phoenix");
        assert_eq!(cards[0].utilization, 42.0);
        assert_eq!(cards[0].memory_total, 1073741824);
        assert_eq!(cards[0].memory_used, 268435456);
        assert_eq!(cards[0].temperature, 51);
    }
}

#[tokio::test]
async fn test_ping_http_tcp_and_ws_reporting() {
    assert_eq!(latency_milliseconds(Duration::from_micros(1500)), 1.5);
    assert_eq!(latency_milliseconds(Duration::from_millis(17)), 17.0);

    // Local TCP ping.
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_ln.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        let _ = tcp_ln.accept().await;
    });
    let lat = tcp_ping(&tcp_addr.to_string(), Duration::from_secs(1))
        .await
        .unwrap();
    assert!(lat >= 0.0);
    let _ = accept_task.await;

    // Local HTTP ping: verifies browser User-Agent & Accept headers, and rejects 403.
    let http_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_ln.local_addr().unwrap();
    let http_srv = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok((mut s, _)) = http_ln.accept().await else { break };
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let first = req.lines().next().unwrap_or("");
            if first.contains("/ok") {
                assert!(req.contains(&format!("user-agent: {HTTP_PING_USER_AGENT}"))
                    || req.contains(&format!("User-Agent: {HTTP_PING_USER_AGENT}")));
                assert!(req.to_ascii_lowercase().contains("accept: */*"));
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            } else {
                let _ = s
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
            let _ = s.shutdown().await;
        }
    });

    let ok_lat = http_ping(&format!("http://{http_addr}/ok"), Duration::from_secs(2))
        .await
        .unwrap();
    assert!(ok_lat >= 0.0);
    assert!(http_ping(&format!("http://{http_addr}/deny"), Duration::from_secs(2))
        .await
        .is_err());
    http_srv.await.unwrap();

    // new_ping_task reports JSON-RPC `agent.pingResult` over WebSocket.
    let ws_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_ln.local_addr().unwrap();
    let ws_srv = tokio::spawn(async move {
        let (stream, _) = ws_ln.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let msg = ws.next().await.unwrap().unwrap();
        msg.into_text().unwrap().to_string()
    });
    let tcp_ws = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
    let (ws_client, _) =
        tokio_tungstenite::client_async(format!("ws://{ws_addr}/"), WsStream::Plain(tcp_ws))
            .await
            .unwrap();
    let conn = SafeConn::new(ws_client);

    let ping_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ping_addr = ping_ln.local_addr().unwrap();
    let _accept2 = tokio::spawn(async move {
        let _ = ping_ln.accept().await;
    });
    new_ping_task(Some(conn.clone()), 42, "tcp".into(), ping_addr.to_string()).await;
    let received = tokio::time::timeout(Duration::from_secs(2), ws_srv)
        .await
        .unwrap()
        .unwrap();
    let parsed: Value = serde_json::from_str(&received).unwrap();
    assert_eq!(parsed["method"], v2::METHOD_AGENT_PING_RESULT);
    assert_eq!(parsed["params"]["task_id"], 42);
    assert_eq!(parsed["params"]["ping_type"], "tcp");
    assert!(parsed["params"]["value_ms"].as_f64().unwrap() >= 0.0);
    let _ = conn.close().await;
}

#[test]
fn test_route_resolution_panic_recovery_and_icmp_matching() {
    assert_eq!(
        resolve_route_target("1.1.1.1", 4).unwrap().to_string(),
        "1.1.1.1"
    );
    assert!(resolve_route_target("1.1.1.1", 6).is_err());
    assert_eq!(route_resolved_target("1.1.1.1", 4), "1.1.1.1");

    let hops = vec![
        v2::RouteHop { ttl: 1, ip: "192.0.2.1".into(), latency_ms: 1.0, timeout: false },
        v2::RouteHop { ttl: 2, ip: "1.1.1.1".into(), latency_ms: 2.0, timeout: false },
    ];
    assert!(route_target_reached(&hops, "1.1.1.1", 4));
    assert!(!route_target_reached(&hops, "8.8.8.8", 4));
    assert!(!route_target_reached(
        &[v2::RouteHop { ttl: 1, ip: "1.1.1.1".into(), latency_ms: 0.0, timeout: true }],
        "1.1.1.1",
        4
    ));

    // Panic recovery inside run_route_probe_with.
    let err = run_route_probe_with("1.1.1.1", 4, 1, |_, _, _| panic!("probe panic")).unwrap_err();
    assert!(err.contains("probe panic"));

    // IPv4 ICMP reply matching (mirrors route_match_test.go).
    let dest4: IpAddr = "203.0.113.8".parse().unwrap();
    let (id4, seq4) = (42u16, 5u16);
    assert_eq!(
        match_ipv4_route_reply(
            &build_icmp_echo_packet(0, id4, seq4, b"lite-route"),
            "203.0.113.8",
            dest4,
            id4,
            seq4
        ),
        (true, true)
    );
    assert!(!match_ipv4_route_reply(
        &build_icmp_echo_packet(0, id4 + 1, seq4, b"lite-route"),
        "203.0.113.8",
        dest4,
        id4,
        seq4
    )
    .0);
    assert!(!match_ipv4_route_reply(
        &build_icmp_echo_packet(0, id4, seq4 - 1, b"lite-route"),
        "203.0.113.8",
        dest4,
        id4,
        seq4
    )
    .0);
    assert!(!match_ipv4_route_reply(
        &build_icmp_echo_packet(0, id4, seq4, b"lite-route"),
        "198.51.100.1",
        dest4,
        id4,
        seq4
    )
    .0);

    let ipv4_hdr = |src: [u8; 4], dst: [u8; 4]| -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[9] = 1;
        h[12..16].copy_from_slice(&src);
        h[16..20].copy_from_slice(&dst);
        h
    };
    let mut te4 = vec![11u8, 0, 0, 0, 0, 0, 0, 0];
    te4.extend_from_slice(&ipv4_hdr([198, 51, 100, 1], [203, 0, 113, 8]));
    te4.extend_from_slice(&build_icmp_echo_packet(8, id4, seq4, b"lite-route"));
    assert_eq!(
        match_ipv4_route_reply(&te4, "198.51.100.1", dest4, id4, seq4),
        (true, false)
    );

    let mut te4_wrong_dest = vec![11u8, 0, 0, 0, 0, 0, 0, 0];
    te4_wrong_dest.extend_from_slice(&ipv4_hdr([198, 51, 100, 1], [203, 0, 113, 9]));
    te4_wrong_dest.extend_from_slice(&build_icmp_echo_packet(8, id4, seq4, b"lite-route"));
    assert!(!match_ipv4_route_reply(&te4_wrong_dest, "198.51.100.1", dest4, id4, seq4).0);

    // IPv6 ICMP reply matching.
    let dest6: IpAddr = "2001:db8::8".parse().unwrap();
    let (id6, seq6) = (7u16, 3u16);
    assert_eq!(
        match_ipv6_route_reply(
            &build_icmp_echo_packet(129, id6, seq6, b"lite-route"),
            "2001:db8::8",
            dest6,
            id6,
            seq6
        ),
        (true, true)
    );
    assert!(!match_ipv6_route_reply(
        &build_icmp_echo_packet(129, id6, seq6 - 1, b"lite-route"),
        "2001:db8::8",
        dest6,
        id6,
        seq6
    )
    .0);

    let ipv6_hdr = |src: Ipv6Addr, dst: Ipv6Addr| -> Vec<u8> {
        let mut h = vec![0u8; 40];
        h[0] = 0x60;
        h[6] = 58;
        h[8..24].copy_from_slice(&src.octets());
        h[24..40].copy_from_slice(&dst.octets());
        h
    };
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst6: Ipv6Addr = "2001:db8::8".parse().unwrap();
    let mut te6 = vec![3u8, 0, 0, 0, 0, 0, 0, 0];
    te6.extend_from_slice(&ipv6_hdr(src6, dst6));
    te6.extend_from_slice(&build_icmp_echo_packet(128, id6, seq6, b"lite-route"));
    assert_eq!(
        match_ipv6_route_reply(&te6, "2001:db8::1", dest6, id6, seq6),
        (true, false)
    );

    let mut te6_wrong_id = vec![3u8, 0, 0, 0, 0, 0, 0, 0];
    te6_wrong_id.extend_from_slice(&ipv6_hdr(src6, dst6));
    te6_wrong_id.extend_from_slice(&build_icmp_echo_packet(128, id6 + 8, seq6, b"other"));
    assert!(!match_ipv6_route_reply(&te6_wrong_id, "2001:db8::1", dest6, id6, seq6).0);
}

#[test]
fn test_b2_01_cpu_non_linux_sample_helpers() {
    assert_eq!(parse_freebsd_cp_time("100 10 50 5 835\n"), Some((165, 1000)));
    assert_eq!(parse_freebsd_cp_time("100 10 50"), None);
    // Windows GetSystemTimes kernel includes idle.
    assert_eq!(calc_windows_cpu_sample(800, 1000, 200), (400, 1200));
    assert_eq!(calc_windows_cpu_sample(1500, 1000, 200), (0, 1200));
}

#[test]
fn test_b2_02_bsd_netstat_ibn_macos_and_freebsd() {
    // macOS 11-column format; lo0 omits Address (10 cols); IPv4 non-<Link#> row must be ignored.
    let macos_out = "\
Name  Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0   16384 <Link#1>                         12345     0     987654    12345     0     987654     0
lo0   16384 127           127.0.0.1          12345     -    9999999    12345     -    9999999     -
en0   1500  <Link#4>      aa:bb:cc:dd:ee:ff  54321     1 1234567890    43210     2  234567890     0
en0   1500  192.168.1     192.168.1.10       54321     - 8888888888    43210     -  888888888     -
";
    let mac = parse_bsd_netstat_ibn(macos_out);
    assert_eq!(mac.len(), 2);
    assert_eq!(mac[0].name, "en0");
    assert_eq!(mac[0].bytes_recv, 1_234_567_890);
    assert_eq!(mac[0].bytes_sent, 234_567_890);
    assert_eq!(mac[1].name, "lo0");
    assert_eq!(mac[1].bytes_recv, 987_654);
    assert_eq!(mac[1].bytes_sent, 987_654);

    // FreeBSD 12-column format with extra Idrop column; lo0 omits Address (11 cols).
    let freebsd_out = "\
Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll
vtnet0 1500 <Link#1>      52:54:00:12:34:56   111111     0     3 4444444444   222222     0 5555555555     0
lo0   16384 <Link#2>                              50     0     0      12000       50     0      12000     0
";
    let fbsd = parse_bsd_netstat_ibn(freebsd_out);
    assert_eq!(fbsd.len(), 2);
    assert_eq!(fbsd[0].name, "lo0");
    assert_eq!(fbsd[0].bytes_recv, 12_000);
    assert_eq!(fbsd[0].bytes_sent, 12_000);
    assert_eq!(fbsd[1].name, "vtnet0");
    assert_eq!(fbsd[1].bytes_recv, 4_444_444_444);
    assert_eq!(fbsd[1].bytes_sent, 5_555_555_555);
}

#[test]
fn test_b2_04_icmp_ipv4_header_strip_raw_and_dgram() {
    let reply = build_icmp_echo_packet(0, 0x1234, 7, b"lite-ping");
    // Raw IPv4 socket and macOS DGRAM IPv4 ICMP socket prepend a 20-byte IPv4 header.
    let mut wrapped = vec![0u8; 20];
    wrapped[0] = 0x45;
    wrapped[9] = 1;
    wrapped.extend_from_slice(&reply);
    assert_eq!(icmp_strip_ipv4_header(&wrapped), reply.as_slice());

    // Linux DGRAM IPv4 ICMP socket delivers headerless ICMP Echo Reply starting with type 0x00.
    assert_eq!(icmp_strip_ipv4_header(&reply), reply.as_slice());
}

#[tokio::test]
async fn test_b2_05_http_ping_ignores_env_proxy() {
    struct EnvRestore(Vec<(String, Option<String>)>);
    impl Drop for EnvRestore {
        fn drop(&mut self) {
            for (k, v) in &self.0 {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });

    let _restore = EnvRestore(
        ["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
            .into_iter()
            .map(|k| {
                let prev = std::env::var(k).ok();
                std::env::set_var(k, "http://127.0.0.1:1");
                (k.to_string(), prev)
            })
            .collect(),
    );

    let ms = http_ping(&format!("http://{addr}/ok"), Duration::from_secs(2))
        .await
        .expect("http_ping must bypass env proxy via no_proxy()");
    assert!(ms >= 0.0);
    let _ = srv.await;
}

#[tokio::test]
async fn test_b2_06_and_b2_13_route_async_resolve_and_partial_hops() {
    assert_eq!(
        resolve_route_target_async("1.1.1.1", 4)
            .await
            .unwrap()
            .to_string(),
        "1.1.1.1"
    );
    assert!(resolve_route_target_async("1.1.1.1", 6).await.is_err());
    assert_eq!(
        resolve_route_target_async("[2001:db8::1]:443", 6)
            .await
            .unwrap()
            .to_string(),
        "2001:db8::1"
    );

    // Mid-trace errors must preserve already-collected hops (B2-13).
    let hop1 = v2::RouteHop {
        ttl: 1,
        ip: "192.0.2.1".to_string(),
        latency_ms: 1.5,
        timeout: false,
    };
    let (hops, err) = run_route_probe_partial_with("1.1.1.1", 4, 3, |_, _, _| {
        (vec![hop1.clone()], Some("send failed".to_string()))
    });
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].ip, "192.0.2.1");
    assert_eq!(err.as_deref(), Some("send failed"));

    let (panic_hops, panic_err) =
        run_route_probe_partial_with("1.1.1.1", 4, 1, |_, _, _| panic!("boom"));
    assert!(panic_hops.is_empty());
    assert!(panic_err.unwrap().contains("boom"));
}

#[test]
fn test_b2_08_macos_and_freebsd_swap_parsers() {
    assert_eq!(
        parse_macos_swapusage("total = 2048.00M  used = 512.00M  free = 1536.00M  (encrypted)"),
        (2048 * 1024 * 1024, 512 * 1024 * 1024)
    );
    assert_eq!(
        parse_macos_swapusage("total = 4.00G  used = 1.50G  free = 2.50G"),
        (
            4 * 1024 * 1024 * 1024,
            (1.5 * 1024.0 * 1024.0 * 1024.0) as u64
        )
    );
    let swapinfo_out = "\
Device          1K-blocks     Used    Avail Capacity
/dev/ada0p3       2097152   524288  1572864    25%
/dev/ada1p3       1048576   262144   786432    25%
Total             3145728   786432  2359296    25%
";
    assert_eq!(
        parse_freebsd_swapinfo(swapinfo_out),
        ((2097152 + 1048576) * 1024, (524288 + 262144) * 1024)
    );
}

#[test]
fn test_b2_09_netstatic_null_interfaces_deserialization() {
    let ns_null: NetStatic = serde_json::from_str(r#"{"interfaces":null,"config":{}}"#).unwrap();
    assert!(ns_null.interfaces.is_empty());

    let ns_entry_null: NetStatic = serde_json::from_str(
        r#"{"interfaces":{"eth0":null,"eth1":[{"timestamp":100,"rx":10,"tx":20}]},"config":{}}"#,
    )
    .unwrap();
    assert!(ns_entry_null.interfaces["eth0"].is_empty());
    assert_eq!(ns_entry_null.interfaces["eth1"].len(), 1);
    assert_eq!(ns_entry_null.interfaces["eth1"][0].rx, 10);
    assert_eq!(ns_entry_null.interfaces["eth1"][0].tx, 20);
}

#[test]
fn test_b2_14_parser_edge_cases() {
    // IPv6 stray leading/trailing colons while preserving valid :: prefixes/suffixes.
    assert_eq!(
        extract_ipv6("ip:2001:db8::42"),
        Some("2001:db8::42".to_string())
    );
    assert_eq!(
        extract_ipv6("addr:2001:db8::1: "),
        Some("2001:db8::1".to_string())
    );
    assert_eq!(extract_ipv6("::1"), Some("::1".to_string()));
    assert_eq!(extract_ipv6("2001:db8::"), Some("2001:db8::".to_string()));

    // nvidia-smi XML must ignore non-<gpu> tags starting with "<gpu" (e.g. <gpu_power_readings>).
    let xml = r#"<nvidia_smi_log>
        <gpu_power_readings><power_draw>100 W</power_draw></gpu_power_readings>
        <gpu id="00000000:01:00.0">
            <product_name>NVIDIA RTX 4090</product_name>
        </gpu>
    </nvidia_smi_log>"#;
    let parsed_gpus = parse_nvidia_smi_xml(xml).unwrap();
    assert_eq!(parsed_gpus.len(), 1);
    assert_eq!(parsed_gpus[0].name, "NVIDIA RTX 4090");

    // cgroup v2 path containing a colon in its scope name.
    assert_eq!(
        parse_cgroup_for_container("0::/scope:1/lxc/myct\n"),
        "lxc"
    );
}
