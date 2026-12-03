package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nuomiiiii/lite-agent/nodemgt/coreadapter"
	nodemgtruntime "github.com/nuomiiiii/lite-agent/nodemgt/runtime"
)

type ipcFrame struct {
	Type    string          `json:"type"`
	ID      uint64          `json:"id,omitempty"`
	Token   string          `json:"token,omitempty"`
	Method  string          `json:"method,omitempty"`
	EventID string          `json:"event_id,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Handled bool            `json:"handled,omitempty"`
	Error   string          `json:"error,omitempty"`
}

type ipcBridge struct {
	conn    net.Conn
	writeMu sync.Mutex
	pending sync.Map
	closed  atomic.Bool
	nextID  atomic.Uint64
	done    chan struct{}
}

func (b *ipcBridge) write(f ipcFrame) error {
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	b.writeMu.Lock()
	_, err = b.conn.Write(append(raw, '\n'))
	b.writeMu.Unlock()
	return err
}

func (b *ipcBridge) callRPC(method string, params any) error {
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	if b.closed.Load() {
		return io.EOF
	}
	id, ch := b.nextID.Add(1), make(chan string, 1)
	b.pending.Store(id, ch)
	if err := b.write(ipcFrame{Type: "rpc", ID: id, Method: method, Params: raw}); err != nil {
		b.pending.Delete(id)
		return err
	}
	select {
	case msg := <-ch:
		if msg != "" {
			return errors.New(msg)
		}
		return nil
	case <-b.done:
		return io.EOF
	}
}

func (b *ipcBridge) readLoop() {
	defer func() { b.closed.Store(true); close(b.done) }()
	for r := bufio.NewReaderSize(b.conn, 64*1024); ; {
		line, err := r.ReadBytes('\n')
		var f ipcFrame
		if len(line) > 0 && json.Unmarshal(line, &f) == nil {
			switch f.Type {
			case "rpc_resp":
				if v, ok := b.pending.LoadAndDelete(f.ID); ok {
					v.(chan string) <- f.Error
				}
			case "control":
				go func(msg ipcFrame) {
					var p any
					if len(msg.Params) > 0 {
						p = msg.Params
					}
					cur := nodemgtruntime.Current()
					_ = b.write(ipcFrame{Type: "control_resp", ID: msg.ID, Handled: cur != nil && cur.HandleControl(p, msg.EventID)})
				}(f)
			}
		}
		if err != nil {
			return
		}
	}
}

func main() {
	ipcNet, ipcAddr := flag.String("ipc-net", "unix", ""), flag.String("ipc-addr", "", "")
	configFile, udpProbe := flag.String("config", "", ""), flag.String("udp-probe", "", "")
	flag.Parse()
	stdin := bufio.NewReader(os.Stdin)
	tokenLine, err := stdin.ReadString('\n')
	token := strings.TrimSpace(tokenLine)
	if *ipcAddr == "" || (err != nil && token == "") {
		os.Exit(1)
	}
	go func() { _, _ = io.Copy(io.Discard, stdin); os.Exit(0) }()
	conn, err := net.DialTimeout(*ipcNet, *ipcAddr, 10*time.Second)
	if err != nil {
		log.Fatalf("nodemgt-runner: dial ipc: %v", err)
	}
	defer conn.Close()
	b := &ipcBridge{conn: conn, done: make(chan struct{})}
	if err := b.write(ipcFrame{Type: "hello", Token: token}); err != nil {
		log.Fatalf("nodemgt-runner: hello: %v", err)
	}
	go b.readLoop()
	configureRuntimeMemory()
	if err := coreadapter.SetUDPProbe(*udpProbe); err != nil {
		_ = b.write(ipcFrame{Type: "ready", Error: err.Error()})
		return
	}
	nodemgtruntime.SetLiveInboundsHook(setProxyMemoryMode)
	send := func(m string, p any) error {
		if err := b.callRPC(m, p); err != nil {
			log.Printf("nodemgt result %s: %v", m, err)
			return err
		}
		return nil
	}
	rt, err := nodemgtruntime.Start(*configFile, func(m string, p any) { _ = send(m, p) })
	if err != nil {
		log.Printf("nodemgt runtime: %v", err)
		_ = b.write(ipcFrame{Type: "ready", Error: err.Error()})
		return
	}
	rt.SetSender(send)
	if b.write(ipcFrame{Type: "ready"}) == nil {
		<-b.done
	}
}
