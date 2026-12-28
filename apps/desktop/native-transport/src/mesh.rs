//! One lazy, application-owned network process per room. Only the host can
//! select its executable and the dedicated, authorized tsnet state directory.
use super::*;
use ffi::RtcEvent;
use std::io::{self, Write};
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};

const MAX_FRAME: usize = 64 * 1024;
const SESSION_LEN: usize = 16;
const LIMIT: usize = 8;
type Subscribers = Arc<Mutex<HashMap<String, Arc<Bus>>>>;

pub(super) struct Mesh {
    executable: PathBuf,
    account: Option<PathBuf>,
    process: Mutex<Option<Arc<Process>>>,
}

struct Process {
    child: Arc<Mutex<Child>>,
    reader_done: Arc<AtomicBool>,
    writer: Mutex<Option<ChildStdin>>,
    subscribers: Subscribers,
    reader: Option<JoinHandle<()>>,
}

pub(super) struct Peer {
    id: String,
    pub(super) tunnel: bool,
    process: Arc<Process>,
}

impl Mesh {
    pub(super) fn new(executable: PathBuf, account: Option<PathBuf>) -> Self {
        Self {
            executable,
            account,
            process: Mutex::new(None),
        }
    }

    fn spawn(&self) -> io::Result<Process> {
        let mut cmd = Command::new(&self.executable);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        if let Some(dir) = &self.account {
            cmd.arg("room").arg(dir);
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let writer = child.stdin.take().unwrap();
        let mut output = child.stdout.take().unwrap();
        let child = Arc::new(Mutex::new(child));
        let monitor = child.clone();
        let reader_done = Arc::new(AtomicBool::new(false));
        let done = reader_done.clone();
        let subscribers = Subscribers::default();
        let sessions = subscribers.clone();
        let reader = thread::spawn(move || {
            let err = loop {
                if let Err(err) = read_frame(&mut output, &sessions) {
                    break err;
                }
            };
            done.store(true, Ordering::Release);
            let pending = std::mem::take(&mut *sessions.lock().unwrap());
            if pending.is_empty() {
                return;
            }
            // The pipe can close just before the OS makes the exit status available.
            let status = poll_exit(&monitor, Duration::from_millis(100));
            let (reason, fields) = reader_failure(&err, status);
            for bus in pending.into_values() {
                bus.post(Message::Rtc(RtcEvent::MeshDiagnostic(fields.clone())));
                bus.post(Message::Rtc(RtcEvent::Error(reason)));
            }
        });
        Ok(Process {
            child,
            reader_done,
            writer: Mutex::new(Some(writer)),
            subscribers,
            reader: Some(reader),
        })
    }

    pub(super) fn open(
        &self,
        session: &Session,
        engine: Engine,
        offer: bool,
    ) -> Result<Peer, &'static str> {
        if matches!(engine, Engine::Tailscale) && self.account.is_none() {
            return Err("mesh-unavailable");
        }
        let mut running = self.process.lock().unwrap();
        if let Some(proc) = running.as_ref() {
            if proc.reader_done.load(Ordering::Acquire)
                || proc
                    .child
                    .lock()
                    .unwrap()
                    .try_wait()
                    .map_err(|_| "mesh-process")?
                    .is_some()
            {
                *running = None;
            }
        }
        if running.is_none() {
            *running = Some(Arc::new(self.spawn().map_err(|_| "mesh-unavailable")?));
        }
        let process = running.as_ref().unwrap().clone();
        let mut sessions = process.subscribers.lock().unwrap();
        if process.reader_done.load(Ordering::Acquire) {
            return Err("mesh-ipc-read");
        }
        if sessions.len() >= LIMIT {
            return Err("overloaded");
        }
        sessions.insert(session.id.clone(), session.bus.clone());
        drop(sessions);
        let peer = Peer {
            tunnel: matches!(engine, Engine::Room) || session.assist,
            id: session.id.clone(),
            process,
        };
        let cfg = &session.host.config;
        peer.command(json!({
            "op":"open", "engine":engine, "server":offer, "assist":session.assist, "diagnostics":true,
            "options":{"stun":cfg.stun, "ports":cfg.ports, "bind":cfg.bind_address}
        }))?;
        Ok(peer)
    }

    pub(super) fn close(&self) {
        let process = self.process.lock().unwrap().take();
        drop(process);
    }
}

fn poll_exit(child: &Mutex<Child>, budget: Duration) -> Option<ExitStatus> {
    let until = Instant::now() + budget;
    loop {
        match child.lock().unwrap().try_wait() {
            Ok(None) if Instant::now() < until => {}
            result => return result.ok().flatten(),
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn reader_failure(err: &io::Error, status: Option<ExitStatus>) -> (&'static str, Value) {
    let failure = match err.kind() {
        io::ErrorKind::UnexpectedEof => "eof",
        io::ErrorKind::InvalidData => "frame",
        _ => "read",
    };
    let mut fields = json!({"stage":"ipc-stop","failure":failure});
    if let Some(status) = status {
        fields["exitCode"] = json!(status.code());
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            fields["exitSignal"] = json!(status.signal());
        }
    }
    let reason = if failure == "frame" {
        "mesh-format"
    } else if status.is_some() {
        "mesh-process"
    } else {
        "mesh-ipc-read"
    };
    (reason, fields)
}

impl Drop for Process {
    fn drop(&mut self) {
        // EOF asks the helper to tear down its virtual stacks and tsnet.
        self.writer.get_mut().unwrap().take();
        if poll_exit(&self.child, Duration::from_millis(500)).is_none() {
            let mut child = self.child.lock().unwrap();
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn read_frame(r: &mut impl Read, sessions: &Subscribers) -> io::Result<()> {
    let mut header = [0; 5 + SESSION_LEN];
    r.read_exact(&mut header)?;
    let size = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
    if size == 0 || size > MAX_FRAME {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let id = std::str::from_utf8(&header[5..]).map_err(|_| io::ErrorKind::InvalidData)?;
    let mut data = vec![0; size];
    r.read_exact(&mut data)?;
    let Some(bus) = sessions.lock().unwrap().get(id).cloned() else {
        return Ok(());
    };
    let event = match header[4] {
        0 => {
            let ev: Value = serde_json::from_slice(&data)?;
            match ev["kind"].as_str() {
                Some("signal") => RtcEvent::Signal(ev["data"].clone()),
                Some("diagnostic") if ev["fields"]["stage"].is_string() => {
                    RtcEvent::MeshDiagnostic(ev["fields"].clone())
                }
                Some("path") if ev["stage"] == "assisting" => RtcEvent::Assisting,
                Some("pair") => {
                    RtcEvent::Pair(ev["sas"].as_str().ok_or(io::ErrorKind::InvalidData)?.into())
                }
                Some("state") if ev["state"] == "open" => RtcEvent::State("open".into()),
                Some("error") if ev["reason"] == "authentication" => {
                    RtcEvent::Error("authentication")
                }
                Some("error") => RtcEvent::Error("mesh-closed"),
                _ => RtcEvent::Error("mesh-format"),
            }
        }
        1 => RtcEvent::Text(data),
        2 => RtcEvent::Binary(data),
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    bus.post(Message::Rtc(event));
    Ok(())
}

impl Peer {
    fn write(&self, kind: u8, body: &[u8]) -> Result<(), &'static str> {
        if body.is_empty() || body.len() > MAX_FRAME {
            return Err("mesh-format");
        }
        let mut frame = Vec::with_capacity(5 + SESSION_LEN + body.len());
        frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
        frame.push(kind);
        frame.extend_from_slice(self.id.as_bytes());
        frame.extend_from_slice(body);
        self.process
            .writer
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .write_all(&frame)
            .map_err(|_| "mesh-ipc-write")
    }

    pub(super) fn command(&self, cmd: Value) -> Result<(), &'static str> {
        self.write(0, cmd.to_string().as_bytes())
    }

    pub(super) fn send(&self, data: &[u8], binary: bool) -> Result<bool, &'static str> {
        self.write(if binary { 2 } else { 1 }, data)?;
        Ok(true)
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.process.subscribers.lock().unwrap().remove(&self.id);
        let _ = self.command(json!({"op":"close"}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_ipc_is_distinct_from_process_exit() {
        let eof = io::Error::from(io::ErrorKind::UnexpectedEof);
        let (reason, fields) = reader_failure(&eof, None);
        assert_eq!(reason, "mesh-ipc-read");
        assert_eq!(fields["stage"], "ipc-stop");
        assert!(fields.get("exitCode").is_none());
        let invalid = io::Error::from(io::ErrorKind::InvalidData);
        assert_eq!(reader_failure(&invalid, None).0, "mesh-format");

        #[cfg(unix)]
        let status = {
            use std::os::unix::process::ExitStatusExt;
            ExitStatus::from_raw(9)
        };
        #[cfg(windows)]
        let status = {
            use std::os::windows::process::ExitStatusExt;
            ExitStatus::from_raw(2)
        };
        let (reason, fields) = reader_failure(&eof, Some(status));
        assert_eq!(reason, "mesh-process");
        #[cfg(unix)]
        assert_eq!(fields["exitSignal"], 9);
        #[cfg(windows)]
        assert_eq!(fields["exitCode"], 2);
    }
}
