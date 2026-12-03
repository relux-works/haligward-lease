#![allow(dead_code)]
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};
pub type TestResult = Result<(), Box<dyn std::error::Error>>;
pub fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|s| (*s).into()).collect()
}
#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}
pub fn read_request(stream: &mut TcpStream) -> Result<HttpRequest, String> {
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let method = fields.first().ok_or("missing method")?.to_string();
    let path = fields.get(1).ok_or("missing path")?.to_string();
    let mut headers = BTreeMap::new();
    loop {
        line.clear();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').ok_or("missing header colon")?;
        headers.insert(k.to_lowercase(), v.trim().into());
    }
    let len = headers
        .get("content-length")
        .and_then(|v: &String| v.parse::<usize>().ok())
        .unwrap_or(0);
    if len > 1 << 20 {
        return Err("body too large".into());
    }
    let mut raw = vec![0; len];
    reader.read_exact(&mut raw).map_err(|e| e.to_string())?;
    if headers
        .get("transfer-encoding")
        .is_some_and(|v| v == "chunked")
    {
        loop {
            line.clear();
            reader.read_line(&mut line).map_err(|e| e.to_string())?;
            let size = usize::from_str_radix(line.trim(), 16).map_err(|e| e.to_string())?;
            if size == 0 {
                line.clear();
                reader.read_line(&mut line).map_err(|e| e.to_string())?;
                break;
            }
            if raw.len().saturating_add(size) > 1 << 20 {
                return Err("body too large".into());
            }
            let start = raw.len();
            raw.resize(start + size, 0);
            reader
                .read_exact(&mut raw[start..])
                .map_err(|e| e.to_string())?;
            let mut ending = [0; 2];
            reader.read_exact(&mut ending).map_err(|e| e.to_string())?;
            if ending != *b"\r\n" {
                return Err("invalid chunk ending".into());
            }
        }
    }
    let body = if raw.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&raw).map_err(|e| e.to_string())?
    };
    Ok(HttpRequest {
        method,
        path,
        headers,
        body,
    })
}
pub struct HttpFixture {
    pub url: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), String>>>,
}
impl HttpFixture {
    pub fn new(
        handler: impl Fn(HttpRequest) -> (u16, Value) + Send + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::raw(move |r| {
            let (status, value) = handler(r);
            (status, value.to_string().into_bytes())
        })
    }
    pub fn raw(
        handler: impl Fn(HttpRequest) -> (u16, Vec<u8>) + Send + 'static,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let req = read_request(&mut stream)?;
                        let (status, body) = handler(req);
                        write!(stream,"HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).map_err(|e|e.to_string())?;
                        stream.write_all(&body).map_err(|e| e.to_string())?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(())
        });
        Ok(Self {
            url,
            stop,
            thread: Some(thread),
        })
    }
    pub fn finish(mut self) -> TestResult {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().map_err(|_| "fixture thread failed")??;
        }
        Ok(())
    }
}
impl Drop for HttpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
