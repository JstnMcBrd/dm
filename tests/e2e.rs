use std::fmt::Display;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv6Addr, SocketAddrV6};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

/// The maximum time to wait for output from a client.
const TIMEOUT: Duration = Duration::from_secs(20);

/// A running `dm` process, which stops on drop.
struct Client {
    process: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
}

impl Client {
    /// Starts a new `dm` process.
    fn spawn() -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_dm"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("Failed to start client");
        let pid = process.id();
        let stdin = process.stdin.take().unwrap();
        let stdout = process.stdout.take().unwrap();

        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                println!("[{pid}] {line}");
                let _ = sender.send(line);
            }
        });

        Self {
            process,
            stdin,
            lines,
        }
    }

    /// Sends a line of input to the client.
    fn send(&mut self, line: impl Display) {
        writeln!(self.stdin, "{line}").unwrap();
    }

    /// Returns the next line of output that contains `text`.
    fn wait_for(&self, text: &str) -> Result<String, RecvTimeoutError> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let time_left = deadline.saturating_duration_since(Instant::now());
            let line = self.lines.recv_timeout(time_left)?;
            if line.contains(text) {
                return Ok(line);
            }
        }
    }
}

/// Ensures clients are killed when the test ends, even if it panics.
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn e2e() {
    let name1 = "Alice";
    let name2 = "Bob";

    let mut client1 = Client::spawn();
    let mut client2 = Client::spawn();

    client1.send(name1);
    client2.send(name2);

    client1.send("l");
    let line = client1
        .wait_for("Address: ")
        .expect("Failed to get address");
    let (_, address) = line.split_once("Address: ").unwrap();
    let mut address: SocketAddrV6 = address.parse().unwrap();

    if std::env::var("GITHUB_ACTIONS").is_ok() {
        address.set_ip(Ipv6Addr::LOCALHOST); // Use localhost on GitHub runners
    }

    client2.send("c");
    client2.send(address);
    client1.wait_for("Connected to").expect("Failed to connect");
    client2.wait_for("Connected to").expect("Failed to connect");

    client2.send(format!("Hello from {name2}"));
    client1
        .wait_for(&format!("{name2}: Hello from {name2}"))
        .expect("Message not received");

    client1.send(format!("Hi from {name1}"));
    client2
        .wait_for(&format!("{name1}: Hi from {name1}"))
        .expect("Message not received");
}
