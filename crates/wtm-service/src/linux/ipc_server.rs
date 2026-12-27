//! Answers root's requests on the service's Unix socket.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::Context;
use tracing::{debug, warn};
use wtm_ipc::{Outcome, PROTOCOL_VERSION, Request, Response, read_frame_with, write_frame_with};
use wtm_sys::pipe::{PipeConnection, PipeListener};

use super::engine::{EngineMsg, Shared};

/// Clients served at the same time; more are turned away.
const MAX_CLIENTS: usize = 16;

/// How long a client waits for the engine, which is between two samples.
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);

/// How often the server looks whether it is to stop.
const STOP_CHECK: Duration = Duration::from_millis(250);

pub struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start(
    shared: Arc<Shared>,
    engine: Sender<EngineMsg>,
    socket: &str,
) -> anyhow::Result<Server> {
    let listener = PipeListener::bind(socket)
        .with_context(|| format!("serving {socket} (is another instance running?)"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::Builder::new()
        .name("ipc-accept".into())
        .spawn(move || {
            let clients = Arc::new(AtomicUsize::new(0));
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept(STOP_CHECK) {
                    Ok(Some(client)) => admit(client, &clients, &shared, &engine),
                    Ok(None) => {}
                    Err(e) => {
                        warn!(error = %e, "a client could not be let in");
                        std::thread::sleep(STOP_CHECK);
                    }
                }
            }
        })?;
    Ok(Server {
        stop,
        thread: Some(thread),
    })
}

/// Owns one client's place, also while unwinding or when no thread starts.
struct Place(Arc<AtomicUsize>);

impl Place {
    fn take(clients: &Arc<AtomicUsize>) -> Option<Self> {
        let taken = clients.fetch_add(1, Ordering::SeqCst);
        // Dropped, and so given back, when it was one too many.
        let place = Self(clients.clone());
        (taken < MAX_CLIENTS).then_some(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn admit(
    client: PipeConnection,
    clients: &Arc<AtomicUsize>,
    shared: &Arc<Shared>,
    engine: &Sender<EngineMsg>,
) {
    let Some(place) = Place::take(clients) else {
        warn!("too many clients; one was turned away");
        return;
    };
    let (shared, engine) = (shared.clone(), engine.clone());
    let started = std::thread::Builder::new()
        .name("ipc-client".into())
        .spawn(move || {
            let _place = place;
            let root = client.client_is_root();
            if let Err(e) = serve(client, root, &shared, &engine) {
                debug!(error = %e, "a client left");
            }
        });
    if let Err(e) = started {
        warn!(error = %e, "no thread for a client; it was turned away");
    }
}

/// Speaks the protocol with one client. The socket's mode lets only root
/// in; `root` is what the kernel says of this one.
fn serve(
    mut client: impl io::Read + io::Write,
    root: bool,
    shared: &Shared,
    engine: &Sender<EngineMsg>,
) -> io::Result<()> {
    let (mut read, mut write) = (Vec::new(), Vec::new());
    let mut send = |client: &mut _, r: &Response| write_frame_with(client, r, &mut write);
    let version = match read_frame_with(&mut client, &mut read)? {
        Request::Hello { version } if root => version,
        Request::Hello { .. } => {
            return send(&mut client, &Response::Error("only root may ask".into()));
        }
        _ => return send(&mut client, &Response::Error("expected Hello".into())),
    };
    let hello = Response::Hello {
        version: PROTOCOL_VERSION,
        admin: true,
    };
    send(&mut client, &hello)?;
    if version != PROTOCOL_VERSION {
        return Ok(());
    }
    loop {
        let request = match read_frame_with(&mut client, &mut read) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            r => r?,
        };
        let response = answer(request, shared, engine);
        send(&mut client, &response)?;
    }
}

fn answer(request: Request, shared: &Shared, engine: &Sender<EngineMsg>) -> Response {
    match request {
        Request::Hello { .. } => Response::Error("already connected".into()),
        Request::Snapshot => {
            let snapshot = shared
                .snapshot
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            snapshot.map_or_else(
                || Response::Error("no snapshot yet".into()),
                |s| Response::Snapshot((*s).clone()),
            )
        }
        Request::Status => Response::Status(
            shared
                .status
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        ),
        Request::Events { after } => Response::Events(shared.events.after(after)),
        Request::Control { target, command } => {
            let (reply, answer) = mpsc::channel();
            let asked = EngineMsg::Control {
                target: target.clone(),
                command,
                reply,
            };
            let failed = |why: &str| Outcome {
                target,
                result: Err(why.into()),
            };
            Response::Control(vec![if engine.send(asked).is_err() {
                failed("the service is stopping")
            } else {
                answer
                    .recv_timeout(CONTROL_TIMEOUT)
                    .unwrap_or_else(|_| failed("the service did not answer in time"))
            }])
        }
        _ => Response::Error("not available on Linux yet".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use wtm_ipc::{read_frame, write_frame};

    /// A client that has said everything already, and what it was told.
    struct Talk {
        says: Cursor<Vec<u8>>,
        hears: Vec<u8>,
    }

    impl io::Read for &mut Talk {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.says.read(buf)
        }
    }

    impl io::Write for &mut Talk {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.hears.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn talk(root: bool, requests: &[Request], engine: &Sender<EngineMsg>) -> Vec<Response> {
        let mut says = Vec::new();
        for r in requests {
            write_frame(&mut says, r).unwrap();
        }
        let mut client = Talk {
            says: Cursor::new(says),
            hears: Vec::new(),
        };
        serve(&mut client, root, &Shared::default(), engine).unwrap();
        let mut hears = Cursor::new(client.hears);
        std::iter::from_fn(|| read_frame(&mut hears).ok()).collect()
    }

    const HELLO: Request = Request::Hello {
        version: PROTOCOL_VERSION,
    };

    #[test]
    fn answers_root_alone_and_only_after_a_greeting() {
        let (engine, _rx) = mpsc::channel();
        let told = talk(false, &[HELLO, Request::Status], &engine);
        assert!(matches!(&told[..], [Response::Error(e)] if e.contains("root")));
        let told = talk(true, &[Request::Status], &engine);
        assert!(matches!(&told[..], [Response::Error(e)] if e.contains("Hello")));
        let old = Request::Hello { version: 1 };
        let told = talk(true, &[old, Request::Status], &engine);
        assert!(
            matches!(&told[..], [Response::Hello { version, .. }] if *version == PROTOCOL_VERSION)
        );
        let told = talk(
            true,
            &[HELLO, Request::Status, Request::Snapshot, Request::Hardware],
            &engine,
        );
        assert!(matches!(
            &told[1..],
            [Response::Status(_), Response::Error(_), Response::Error(e)] if e.contains("Linux")
        ));
    }

    #[test]
    fn a_stopped_engine_is_an_answer_too() {
        let (engine, rx) = mpsc::channel();
        drop(rx);
        let target = wtm_core::control::ProcessRef {
            pid: 5_000_000,
            create_time: 0,
            name: "x".into(),
        };
        let command = wtm_ipc::Command::Unlimit;
        let told = talk(
            true,
            &[HELLO, Request::Control { target, command }],
            &engine,
        );
        assert!(matches!(&told[1], Response::Control(o)
            if o[0].result.as_ref().unwrap_err().contains("stopping")));
    }

    #[test]
    fn places_are_limited_and_given_back() {
        let clients = Arc::new(AtomicUsize::new(0));
        let mut held: Vec<Place> = (0..MAX_CLIENTS)
            .map(|_| Place::take(&clients).unwrap())
            .collect();
        assert!(Place::take(&clients).is_none());
        held.pop();
        assert!(Place::take(&clients).is_some());
        drop(held);
        assert_eq!(clients.load(Ordering::SeqCst), 0);
    }
}
