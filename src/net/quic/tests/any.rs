//! The driver under clients and handlers that do anything, in any order.

use super::*;
use proptest::prelude::*;
use tokio::sync::watch;
use tokio::task::JoinSet;

/// What a handler does with a stream, by the stream's first byte.
#[derive(Debug, Clone, Copy)]
enum Handler {
    /// Sends back what comes, to the end.
    Echo,
    /// Drops the stream, unread and unfinished.
    Drop,
    /// Ends its side without a read.
    Finish,
    /// Stops the client and resets its own side.
    Abort,
    /// Sends more than the client's windows take at once.
    Pour,
    /// Holds the stream until its connection is over.
    Hold,
    /// Holds the stream for longer than the endpoint lasts.
    Linger,
    /// Closes the connection.
    Close,
}

const HANDLERS: [Handler; 8] = [
    Handler::Echo,
    Handler::Drop,
    Handler::Finish,
    Handler::Abort,
    Handler::Pour,
    Handler::Hold,
    Handler::Linger,
    Handler::Close,
];

/// What a client does with a stream it has written its request to.
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// Finishes its side and reads to the end.
    Read,
    /// Finishes its side and stops the server's.
    Stop,
    Reset,
    /// Leaves the stream as it is and reads nothing.
    Leave,
}

#[derive(Debug, Clone)]
enum Act {
    /// Another client connects. It may give up after a few turns.
    Connect {
        patience: Option<u8>,
    },
    /// A client opens a stream for `handler`, with `length` bytes.
    Open {
        client: usize,
        handler: usize,
        length: usize,
        ending: Ending,
    },
    /// A client goes on from another port.
    Move {
        client: usize,
    },
    Close {
        client: usize,
    },
    /// A client is gone without a word.
    Vanish {
        client: usize,
    },
    /// Something that is no packet of any connection reaches the socket or the inbox.
    Noise {
        bytes: Vec<u8>,
        inbox: bool,
    },
    /// The core's other tasks run.
    Turns(u8),
    Sleep,
}

fn act() -> impl Strategy<Value = Act> {
    let client = 0..8usize;
    let ending = prop_oneof![
        3 => Just(Ending::Read),
        1 => Just(Ending::Stop),
        1 => Just(Ending::Reset),
        1 => Just(Ending::Leave),
    ];
    prop_oneof![
        2 => prop::option::weighted(0.3, any::<u8>()).prop_map(|patience| Act::Connect { patience }),
        8 => (client.clone(), 0..HANDLERS.len(), 0..60_000usize, ending).prop_map(
            |(client, handler, length, ending)| Act::Open { client, handler, length, ending }
        ),
        1 => client.clone().prop_map(|client| Act::Move { client }),
        1 => client.clone().prop_map(|client| Act::Close { client }),
        1 => client.prop_map(|client| Act::Vanish { client }),
        2 => (prop::collection::vec(any::<u8>(), 1..1500), any::<bool>())
            .prop_map(|(bytes, inbox)| Act::Noise { bytes, inbox }),
        6 => any::<u8>().prop_map(Act::Turns),
        1 => Just(Act::Sleep),
    ]
}

/// Connections drain in three probe timeouts, which start from this.
fn quick(mut transport: TransportConfig) -> TransportConfig {
    transport.initial_rtt(Duration::from_millis(5));
    transport
}

async fn handle(
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    mut over: watch::Receiver<()>,
) {
    let Ok(Some(mut chunks)) = recv.read().await else {
        return;
    };
    match HANDLERS[usize::from(chunks[0][0])] {
        Handler::Echo => loop {
            for chunk in chunks {
                let _ = send.write_until(chunk, 0).await;
            }
            chunks = match recv.read().await {
                Ok(Some(chunks)) => chunks,
                Ok(None) => return drop(send.finish()),
                Err(Gone) => return,
            };
        },
        Handler::Drop => {}
        Handler::Finish => drop(send.finish()),
        Handler::Abort => {
            recv.stop(1u32.into());
            send.reset(2u32.into());
        }
        Handler::Pour => {
            let much = Bytes::from(vec![0; 2 << 20]);
            let _ = send.write_until(much, 0).await;
        }
        Handler::Hold => {
            while !conn.is_closed() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Handler::Linger => {
            let _ = over.changed().await;
        }
        Handler::Close => conn.close(3u32.into(), b""),
    }
}

/// Serves every stream of every connection, each in a task of `tasks`. The sender of `over`
/// goes once the endpoint is gone.
async fn serve(endpoint: Endpoint, tasks: Rc<RefCell<JoinSet<()>>>, over: watch::Receiver<()>) {
    let mut attempts = 0u8;
    while let Some(incoming) = endpoint.accept().await {
        let (streams, over) = (tasks.clone(), over.clone());
        // Some are taken up at once and some late.
        attempts = attempts.wrapping_add(37);
        let late = attempts % 64;
        tasks.borrow_mut().spawn_local(async move {
            turn(late).await;
            let Ok(conn) = incoming.accept().await else {
                return;
            };
            while let Ok((send, recv)) = conn.accept_bi().await {
                let stream = handle(conn.clone(), send, recv, over.clone());
                streams.borrow_mut().spawn_local(stream);
            }
        });
    }
}

/// A request on a stream of its own for `handler`, and what becomes of the stream.
async fn request(conn: quinn::Connection, handler: usize, length: usize, ending: Ending) {
    let Ok((mut up, mut down)) = conn.open_bi().await else {
        return;
    };
    let handler = u8::try_from(handler).unwrap();
    // The server may have ended the stream or the connection at any point.
    let _ = up.write_all(&vec![handler; 1 + length]).await;
    match ending {
        Ending::Read => {
            let _ = up.finish();
            let answer = down.read_to_end(usize::MAX).await;
            if let (Handler::Echo, Ok(answer)) = (HANDLERS[usize::from(handler)], answer) {
                assert_eq!(answer.len(), 1 + length);
            }
        }
        Ending::Stop => {
            let _ = up.finish();
            let _ = down.stop(4u32.into());
        }
        Ending::Reset => drop(up.reset(5u32.into())),
        Ending::Leave => drop(conn.closed().await),
    }
}

/// Whether a new client gets the answer to a request.
async fn answered(addr: SocketAddr) -> bool {
    let request = vec![0; 5000];
    let exchange = async {
        let client = client();
        let conn = client.connect(addr, "a.test").unwrap().await.ok()?;
        let (mut up, mut down) = conn.open_bi().await.ok()?;
        up.write_all(&request).await.ok()?;
        up.finish().ok()?;
        down.read_to_end(usize::MAX).await.ok()
    };
    let answer = tokio::time::timeout(PATIENCE / 4, exchange).await;
    answer.is_ok_and(|answer| answer == Some(request))
}

struct Client {
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    /// Requests that end while the connection lasts.
    due: JoinSet<()>,
    others: JoinSet<()>,
}

async fn run(acts: Vec<Act>) {
    let (fd, addr) = socket();
    let config = server_config(quick(transport(IDLE)));
    let endpoint = Endpoint::new(fd, config, Some(0)).unwrap();
    let tasks = Rc::new(RefCell::new(JoinSet::new()));
    let (over, gone) = watch::channel(());
    let accepting = tokio::task::spawn_local(serve(endpoint.clone(), tasks.clone(), gone));
    let mut clients: Vec<Client> = Vec::new();
    let stray = UdpSocket::bind("127.0.0.1:0").unwrap();
    for act in acts {
        let count = clients.len().max(1);
        match act {
            Act::Connect { patience } => {
                let endpoint = client();
                let connecting = endpoint.connect(addr, "a.test").unwrap();
                let give_up = async {
                    match patience {
                        Some(turns) => turn(turns).await,
                        None => std::future::pending().await,
                    }
                };
                tokio::select! {
                    conn = connecting => clients.push(Client {
                        endpoint,
                        conn: conn.unwrap(),
                        due: JoinSet::new(),
                        others: JoinSet::new(),
                    }),
                    () = give_up => {}
                }
            }
            Act::Open {
                client,
                handler,
                length,
                ending,
            } => {
                if let Some(client) = clients.get_mut(client % count) {
                    let request = request(client.conn.clone(), handler, length, ending);
                    let waits = matches!(HANDLERS[handler], Handler::Hold | Handler::Linger);
                    if matches!(ending, Ending::Read) && !waits {
                        client.due.spawn_local(request);
                    } else {
                        client.others.spawn_local(request);
                    }
                }
            }
            Act::Move { client } => {
                if let Some(client) = clients.get(client % count) {
                    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                    client.endpoint.rebind(socket).unwrap();
                }
            }
            Act::Close { client } => {
                if let Some(client) = clients.get(client % count) {
                    client.conn.close(6u32.into(), b"");
                }
            }
            Act::Vanish { client } => {
                if client < clients.len() {
                    let client = clients.swap_remove(client);
                    // Nothing the client has to say from here on finds the server.
                    let nowhere = UdpSocket::bind("127.0.0.1:0").unwrap();
                    nowhere.connect("127.0.0.1:9").unwrap();
                    client.endpoint.rebind(nowhere).unwrap();
                }
            }
            Act::Noise {
                bytes,
                inbox: false,
            } => drop(stray.send_to(&bytes, addr)),
            Act::Noise { bytes, inbox: true } => {
                let steer = endpoint.0.socket.steer.as_ref().unwrap();
                steer.inbox.push(Datagram {
                    addr: stray.local_addr().unwrap(),
                    dst_ip: None,
                    ecn: None,
                    bytes,
                });
            }
            Act::Turns(turns) => turn(turns).await,
            Act::Sleep => tokio::time::sleep(Duration::from_millis(2)).await,
        }
    }
    assert!(answered(addr).await, "a new client is served");
    let due = async {
        for client in &mut clients {
            while let Some(request) = client.due.join_next().await {
                request.unwrap();
            }
        }
    };
    let due = tokio::time::timeout(PATIENCE / 4, due).await;
    assert!(due.is_ok(), "the clients get their answers");

    // The end of a core, with one more client on its way: the connections that are left close,
    // and the socket goes.
    let last = client();
    let connecting = last.connect(addr, "a.test").unwrap();
    let last = tokio::task::spawn_local(async move { drop(connecting.await) });
    turn(u8::try_from(clients.len() * 9 % 40).unwrap()).await;
    endpoint.close(0u32.into(), b"");
    let idle = tokio::time::timeout(PATIENCE / 4, endpoint.wait_idle()).await;
    assert!(idle.is_ok(), "the connections end");
    let socket = endpoint.socket();
    drop(endpoint);
    accepting.await.unwrap();
    let released = async {
        while socket.strong_count() > 0 {
            tokio::task::yield_now().await;
        }
    };
    let released = tokio::time::timeout(PATIENCE / 4, released).await;
    assert!(released.is_ok(), "the socket is released");
    drop((over, last));
    let ended = async {
        while let Some(task) = poll_fn(|cx| tasks.borrow_mut().poll_join_next(cx)).await {
            task.unwrap();
        }
    };
    let ended = tokio::time::timeout(PATIENCE / 4, ended).await;
    assert!(ended.is_ok(), "every handler finds its connection over");
}

async fn turn(turns: u8) {
    for _ in 0..turns {
        tokio::task::yield_now().await;
    }
}

/// 64 cases, or as many as `PROPTEST_CASES` says.
fn config() -> ProptestConfig {
    let mut config = ProptestConfig::default();
    if std::env::var_os("PROPTEST_CASES").is_none() {
        config.cases = 64;
    }
    config
}

proptest! {
    #![proptest_config(config())]

    /// Whatever its clients and handlers did, the driver serves the next client, ends every
    /// connection and lets go of the socket.
    #[test]
    fn the_driver_goes_on_whatever_its_clients_do(acts in prop::collection::vec(act(), 1..40)) {
        on_core(run(acts));
    }
}
