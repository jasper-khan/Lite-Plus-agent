use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub enum WsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl WsStream {
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        match self {
            WsStream::Plain(s) => s.peer_addr().ok(),
            WsStream::Tls(s) => s.get_ref().0.peer_addr().ok(),
        }
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_flush(cx),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            WsStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            WsStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

type WsSink = SplitSink<WebSocketStream<WsStream>, Message>;
type WsSource = SplitStream<WebSocketStream<WsStream>>;
type PongHandler = Arc<dyn Fn(&[u8]) + Send + Sync>;

#[derive(Clone)]
pub struct SafeConn {
    inner: Arc<SafeConnInner>,
}

#[derive(Clone)]
pub struct WeakSafeConn {
    inner: Weak<SafeConnInner>,
}

impl WeakSafeConn {
    pub fn upgrade(&self) -> Option<SafeConn> {
        self.inner.upgrade().map(|inner| SafeConn { inner })
    }

    pub fn strong_count(&self) -> usize {
        self.inner.strong_count()
    }
}

struct SafeConnInner {
    sink: AsyncMutex<Option<WsSink>>,
    source: AsyncMutex<Option<WsSource>>,
    remote_addr: Option<SocketAddr>,
    close_tx: watch::Sender<bool>,
    deadline_tx: watch::Sender<Option<Instant>>,
    pong_handler: StdMutex<Option<PongHandler>>,
    ignore_ping_flush_timeout: std::sync::atomic::AtomicBool,
}

impl SafeConn {
    pub fn new(stream: WebSocketStream<WsStream>) -> Self {
        let remote_addr = stream.get_ref().peer_addr();
        let (sink, source) = stream.split();
        let (close_tx, _) = watch::channel(false);
        let (deadline_tx, _) = watch::channel(None);
        Self {
            inner: Arc::new(SafeConnInner {
                sink: AsyncMutex::new(Some(sink)),
                source: AsyncMutex::new(Some(source)),
                remote_addr,
                close_tx,
                deadline_tx,
                pong_handler: StdMutex::new(None),
                ignore_ping_flush_timeout: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    pub fn set_ignore_ping_flush_timeout(&self, ignore: bool) {
        self.inner
            .ignore_ping_flush_timeout
            .store(ignore, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn downgrade(&self) -> WeakSafeConn {
        WeakSafeConn {
            inner: Arc::downgrade(&self.inner),
        }
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub fn remote_addr(&self) -> Option<SocketAddr> {
        self.inner.remote_addr
    }

    fn is_closed(&self) -> bool {
        *self.inner.close_tx.borrow()
    }

    pub async fn write_message(&self, msg: Message) -> Result<(), String> {
        if self.is_closed() {
            return Err("use of closed network connection".to_string());
        }

        let mut guard = tokio::select! {
            biased;
            _ = self.wait_closed() => return Err("use of closed network connection".to_string()),
            guard = self.inner.sink.lock() => guard,
        };
        if self.is_closed() {
            *guard = None;
            return Err("use of closed network connection".to_string());
        }
        let Some(sink) = guard.as_mut() else {
            return Err("use of closed network connection".to_string());
        };

        tokio::select! {
            biased;
            _ = self.wait_closed() => {
                // Drop sink immediately to abort any stalled socket write.
                *guard = None;
                Err("use of closed network connection".to_string())
            }
            res = tokio::time::timeout(WRITE_TIMEOUT, sink.send(msg)) => {
                match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => {
                        *guard = None;
                        Err("websocket write timeout".to_string())
                    }
                }
            }
        }
    }

    async fn flush_sink(&self) -> Result<(), String> {
        if self.is_closed() {
            return Err("use of closed network connection".to_string());
        }
        let mut guard = tokio::select! {
            biased;
            _ = self.wait_closed() => return Err("use of closed network connection".to_string()),
            guard = self.inner.sink.lock() => guard,
        };
        if self.is_closed() {
            *guard = None;
            return Err("use of closed network connection".to_string());
        }
        let Some(sink) = guard.as_mut() else {
            return Err("use of closed network connection".to_string());
        };
        tokio::select! {
            biased;
            _ = self.wait_closed() => {
                *guard = None;
                Err("use of closed network connection".to_string())
            }
            res = tokio::time::timeout(WRITE_TIMEOUT, sink.flush()) => {
                match res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => {
                        // Preserve sink when remote keepalive timeout is ignored so writes survive.
                        if !self
                            .inner
                            .ignore_ping_flush_timeout
                            .load(std::sync::atomic::Ordering::Relaxed)
                        {
                            *guard = None;
                        }
                        Err("websocket write timeout".to_string())
                    }
                }
            }
        }
    }

    pub async fn write_text(&self, data: Vec<u8>) -> Result<(), String> {
        let text = String::from_utf8(data).map_err(|e| format!("invalid utf8 text frame: {e}"))?;
        self.write_message(Message::Text(text.into())).await
    }

    pub async fn write_binary(&self, data: Vec<u8>) -> Result<(), String> {
        self.write_message(Message::Binary(data.into())).await
    }

    pub async fn write_ping(&self, data: Vec<u8>) -> Result<(), String> {
        self.write_message(Message::Ping(data.into())).await
    }

    pub async fn write_json<T: Serialize>(&self, value: &T) -> Result<(), String> {
        let text = serde_json::to_string(value).map_err(|e| e.to_string())?;
        self.write_message(Message::Text(text.into())).await
    }

    pub async fn close(&self) -> Result<(), String> {
        self.inner.close_tx.send_replace(true);
        // Break any callback closures that might hold external state.
        *self.inner.pong_handler.lock().unwrap() = None;

        // Acquire sink after signaling close so any in-flight write aborts first.
        let mut sink_guard = self.inner.sink.lock().await;
        if let Some(mut sink) = sink_guard.take() {
            let _ = tokio::time::timeout(Duration::from_millis(200), sink.close()).await;
        }
        drop(sink_guard);

        // Try dropping source if not currently locked; if locked, read_message clears it on exit.
        if let Ok(mut src_guard) = self.inner.source.try_lock() {
            *src_guard = None;
        }
        Ok(())
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.inner.deadline_tx.send_replace(deadline);
    }

    pub fn set_pong_handler<F>(&self, handler: F)
    where
        F: Fn(&[u8]) + Send + Sync + 'static,
    {
        *self.inner.pong_handler.lock().unwrap() = Some(Arc::new(handler));
    }

    pub fn attach_read_keepalive(&self, wait: Duration) {
        self.set_read_deadline(Some(Instant::now() + wait));
        let weak = self.downgrade();
        self.set_pong_handler(move |_| {
            if let Some(conn) = weak.upgrade() {
                conn.set_read_deadline(Some(Instant::now() + wait));
            }
        });
    }

    /// Reads the next data message (`Text` or `Binary`), handling control frames
    /// (`Ping` auto-pong flush, `Pong` callback + deadline extension) identically to gorilla/websocket.
    pub async fn read_message(&self) -> Result<Message, String> {
        let mut guard = self.inner.source.lock().await;
        let mut deadline_rx = self.inner.deadline_tx.subscribe();
        loop {
            if self.is_closed() {
                *guard = None;
                return Err("use of closed network connection".to_string());
            }
            let Some(source) = guard.as_mut() else {
                return Err("use of closed network connection".to_string());
            };

            let deadline = *deadline_rx.borrow_and_update();
            let frame = match deadline {
                Some(dl) => {
                    let sleep = tokio::time::sleep_until(dl);
                    tokio::pin!(sleep);
                    tokio::select! {
                        biased;
                        _ = self.wait_closed() => {
                            *guard = None;
                            return Err("use of closed network connection".to_string());
                        }
                        res = deadline_rx.changed() => {
                            if res.is_err() {
                                *guard = None;
                                return Err("use of closed network connection".to_string());
                            }
                            continue;
                        }
                        _ = &mut sleep => {
                            *guard = None;
                            return Err("websocket read timeout".to_string());
                        }
                        item = source.next() => item,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = self.wait_closed() => {
                            *guard = None;
                            return Err("use of closed network connection".to_string());
                        }
                        res = deadline_rx.changed() => {
                            if res.is_err() {
                                *guard = None;
                                return Err("use of closed network connection".to_string());
                            }
                            continue;
                        }
                        item = source.next() => item,
                    }
                }
            };

            match frame {
                Some(Ok(Message::Pong(payload))) => {
                    let handler = self.inner.pong_handler.lock().unwrap().clone();
                    if let Some(h) = handler {
                        h(&payload);
                    }
                }
                Some(Ok(Message::Ping(_))) => {
                    // tungstenite automatically queues the Pong frame on Ping receipt;
                    // flush the sink instead of sending a duplicate Pong.
                    if let Err(err) = self.flush_sink().await {
                        let lower = err.to_ascii_lowercase();
                        let ignore = self
                            .inner
                            .ignore_ping_flush_timeout
                            .load(std::sync::atomic::Ordering::Relaxed)
                            && (lower.contains("timeout")
                                || lower.contains("close sent")
                                || lower.contains("sending after closing"));
                        if !ignore {
                            *guard = None;
                            return Err(err);
                        }
                    }
                }
                Some(Ok(Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) => {
                    *guard = None;
                    return Err("websocket closed by peer".to_string());
                }
                Some(Ok(msg @ (Message::Text(_) | Message::Binary(_)))) => {
                    return Ok(msg);
                }
                Some(Err(e)) => {
                    *guard = None;
                    return Err(e.to_string());
                }
                None => {
                    *guard = None;
                    return Err("websocket EOF".to_string());
                }
            }
        }
    }

    async fn wait_closed(&self) {
        let mut rx = self.inner.close_tx.subscribe();
        if *rx.borrow_and_update() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}
