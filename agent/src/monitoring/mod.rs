pub mod netstatic;
pub mod unit;

use serde::Serialize;

use crate::runtimeconfig;

#[derive(Serialize)]
struct Report {
    cpu: CpuReport,
    ram: UsageReport,
    swap: UsageReport,
    load: LoadReport,
    disk: UsageReport,
    network: NetworkReport,
    connections: ConnectionsReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    gpu: Option<GpuReportPayload>,
    uptime: u64,
    process: i32,
    message: String,
}

#[derive(Serialize)]
struct CpuReport {
    usage: f64,
}

#[derive(Serialize)]
struct UsageReport {
    total: u64,
    used: u64,
}

#[derive(Serialize)]
struct LoadReport {
    load1: f64,
    load5: f64,
    load15: f64,
}

#[derive(Serialize)]
struct NetworkReport {
    up: u64,
    down: u64,
    #[serde(rename = "totalUp")]
    total_up: u64,
    #[serde(rename = "totalDown")]
    total_down: u64,
}

#[derive(Serialize)]
struct ConnectionsReport {
    tcp: i32,
    udp: i32,
}

#[derive(Serialize)]
#[serde(untagged)]
enum GpuReportPayload {
    Models {
        models: Vec<String>,
    },
    Detailed {
        count: usize,
        average_usage: f64,
        detailed_info: Vec<GpuDeviceReport>,
    },
}

#[derive(Serialize)]
struct GpuDeviceReport {
    name: String,
    memory_total: u64,
    memory_used: u64,
    utilization: f64,
    temperature: u64,
}

pub fn generate_report() -> Vec<u8> {
    let mut message = String::new();

    let cpu_info = unit::cpu();
    let cpu_usage = if cpu_info.cpu_usage <= 0.001 || !cpu_info.cpu_usage.is_finite() {
        0.001
    } else {
        cpu_info.cpu_usage
    };

    let ram_info = unit::ram();
    let swap_info = unit::swap();
    let load_info = unit::load();
    let disk_info = unit::disk();

    let (total_up, total_down, network_up, network_down) = match unit::network_speed() {
        Ok(vals) => vals,
        Err(err) => {
            message.push_str(&format!("failed to get network speed: {err}\n"));
            (0, 0, 0, 0)
        }
    };

    let (tcp_count, udp_count) = match unit::connections_count() {
        Ok(vals) => vals,
        Err(err) => {
            message.push_str(&format!("failed to get connections: {err}\n"));
            (0, 0)
        }
    };

    let uptime = match unit::uptime() {
        Ok(u) => u,
        Err(err) => {
            message.push_str(&format!("failed to get uptime: {err}\n"));
            0
        }
    };

    let process = unit::process_count();

    let mut gpu: Option<GpuReportPayload> = None;
    if runtimeconfig::gpu_enabled() {
        match unit::get_detailed_gpu_info() {
            Err(err) => {
                message.push_str(&format!("failed to get detailed GPU info: {err}\n"));
                if let Ok(models) = unit::get_detailed_gpu_host() {
                    if !models.is_empty() {
                        gpu = Some(GpuReportPayload::Models { models });
                    }
                }
            }
            Ok(gpu_info) if !gpu_info.is_empty() => {
                let count = gpu_info.len();
                let mut total_usage = 0.0;
                let mut detailed_info = Vec::with_capacity(count);
                for info in gpu_info {
                    total_usage += info.utilization;
                    detailed_info.push(GpuDeviceReport {
                        name: info.name,
                        memory_total: info.memory_total,
                        memory_used: info.memory_used,
                        utilization: info.utilization,
                        temperature: info.temperature,
                    });
                }
                gpu = Some(GpuReportPayload::Detailed {
                    count,
                    average_usage: total_usage / count as f64,
                    detailed_info,
                });
            }
            Ok(_) => {}
        }
    }

    let report = Report {
        cpu: CpuReport { usage: cpu_usage },
        ram: UsageReport {
            total: ram_info.total,
            used: ram_info.used,
        },
        swap: UsageReport {
            total: swap_info.total,
            used: swap_info.used,
        },
        load: LoadReport {
            load1: load_info.load1,
            load5: load_info.load5,
            load15: load_info.load15,
        },
        disk: UsageReport {
            total: disk_info.total,
            used: disk_info.used,
        },
        network: NetworkReport {
            up: network_up,
            down: network_down,
            total_up,
            total_down,
        },
        connections: ConnectionsReport {
            tcp: tcp_count,
            udp: udp_count,
        },
        gpu,
        uptime,
        process,
        message,
    };

    serde_json::to_vec(&report).unwrap_or_else(|err| {
        eprintln!("Failed to marshal data: {err}");
        b"{}".to_vec()
    })
}
