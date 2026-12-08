use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit},
};
use hkdf::Hkdf;
use ml_kem::{
    Ciphertext, EncapsulationKey, MlKem768, SharedKey,
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
};
use sha2::Sha256;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddrV6, TcpListener, TcpStream};
use std::thread;
use zeroize::Zeroizing;

fn main() {
    let name = get_input("Name").expect("Could not get input");
    let name = sanitize(&name);

    // Establish TCP connection
    let stream = loop {
        let choice = get_input("Connect/Listen (c/l)").expect("Could not get input");
        match choice.to_lowercase().as_str() {
            "connect" | "c" => break connect(),
            "listen" | "l" => break listen(),
            _ => println!("Invalid choice"),
        }
    };
    println!(
        "Connected to {}",
        stream.peer_addr().expect("Failed to get peer address")
    );

    // Initialize encryption (and zeroize shared keys)
    let (send_cipher, receive_cipher) = {
        let (send_key, receive_key) = exchange_keys(&stream);
        (derive_cipher(&send_key), derive_cipher(&receive_key))
    };
    let mut send_counter = 0u64;
    let mut receive_counter = 0u64;

    // Exchange names
    send_encrypted(&stream, &send_cipher, &mut send_counter, name.as_bytes())
        .expect("Failed to send name");
    let peer_name_bytes = receive_encrypted(&stream, &receive_cipher, &mut receive_counter)
        .expect("Failed to receive peer name");
    let peer_name = String::from_utf8(peer_name_bytes).expect("Failed to parse peer name");
    let peer_name = sanitize(&peer_name);

    println!();

    // Send messages
    thread::spawn({
        let stream = stream.try_clone().expect("Failed to clone stream");
        move || loop {
            let message = prompt_message().expect("Could not prompt message");
            let message = sanitize(&message);
            send_encrypted(&stream, &send_cipher, &mut send_counter, message.as_bytes())
                .expect("Failed to send message");
            println!("{name}: {message}");
        }
    });

    // Receive messages
    loop {
        let message_bytes = receive_encrypted(&stream, &receive_cipher, &mut receive_counter)
            .expect("Failed to receive message");
        let message = String::from_utf8(message_bytes).expect("Failed to parse message");
        let message = sanitize(&message);
        println!("{peer_name}: {message}");
    }
}

/// Escapes control characters so text cannot forge lines or inject terminal escape sequences.
fn sanitize(text: &str) -> String {
    text.replace(char::is_control, "�")
}

fn connect() -> TcpStream {
    let address = get_input("Address").expect("Could not get input");
    println!("Connecting...");

    loop {
        match TcpStream::connect(&address) {
            Ok(stream) => break stream,
            Err(e) => println!("Failed to send connection: {e}"),
        }
    }
}

fn listen() -> TcpStream {
    let listener = TcpListener::bind("[::]:0").expect("Failed to bind to port");

    let IpAddr::V6(ipv6) =
        local_ip_address::local_ipv6().expect("Failed to get local IPv6 address")
    else {
        panic!("local_ip_address::local_ipv6 returned non-IPv6 address");
    };
    let port = listener
        .local_addr()
        .expect("Failed to get local address")
        .port();
    let address = SocketAddrV6::new(ipv6, port, 0, 0);

    println!("Address: {address}");
    println!("Listening...");

    loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) => println!("Failed to receive connection: {e}"),
        }
    }
}

/// Establishes one ML-KEM-768 shared key for each direction.
fn exchange_keys(stream: &TcpStream) -> (Zeroizing<SharedKey>, Zeroizing<SharedKey>) {
    let (dk, ek) = MlKem768::generate_keypair();

    send_tcp(stream, &ek.to_bytes()).expect("Failed to send encapsulation key");
    let peer_ek_bytes = receive_tcp(stream).expect("Failed to receive encapsulation key");
    let peer_ek = EncapsulationKey::<MlKem768>::new_from_slice(&peer_ek_bytes)
        .expect("Failed to parse encapsulation key");

    let (ct, send_key) = peer_ek.encapsulate();
    let send_key = Zeroizing::new(send_key);

    send_tcp(stream, &ct).expect("Failed to send ciphertext");
    let peer_ct_bytes = receive_tcp(stream).expect("Failed to receive ciphertext");
    let peer_ct = Ciphertext::<MlKem768>::try_from(peer_ct_bytes.as_slice())
        .expect("Failed to parse ciphertext");

    let receive_key = dk.decapsulate(&peer_ct);
    let receive_key = Zeroizing::new(receive_key);

    (send_key, receive_key)
}

fn derive_cipher(shared_key: &SharedKey) -> ChaCha20Poly1305 {
    let hkdf = Hkdf::<Sha256>::new(None, shared_key);
    let mut symmetric_key = Zeroizing::new(Key::default());
    hkdf.expand(b"dm/session-key", &mut symmetric_key)
        .expect("Failed to derive symmetric key");
    ChaCha20Poly1305::new(&symmetric_key)
}

fn get_input(prompt: &str) -> Result<String, io::Error> {
    print!("{prompt}: ");
    io::stdout().flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_owned())
}

fn prompt_message() -> Result<String, io::Error> {
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;

    // Clear the input
    print!("\x1b[1A\x1b[2K");
    io::stdout().flush()?;

    Ok(input.trim().to_owned())
}

/// Builds a nonce from a message counter.
fn counter_nonce(counter: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn send_encrypted(
    stream: &TcpStream,
    cipher: &ChaCha20Poly1305,
    counter: &mut u64,
    plaintext: &[u8],
) -> Result<(), io::Error> {
    *counter += 1;
    let nonce = counter_nonce(*counter);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(io::Error::other)?;
    send_tcp(stream, &ciphertext)
}

fn receive_encrypted(
    stream: &TcpStream,
    cipher: &ChaCha20Poly1305,
    counter: &mut u64,
) -> Result<Vec<u8>, io::Error> {
    *counter += 1;
    let nonce = counter_nonce(*counter);
    let ciphertext = receive_tcp(stream)?;
    cipher
        .decrypt(&nonce, ciphertext.as_slice())
        .map_err(io::Error::other)
}

fn send_tcp(mut stream: &TcpStream, bytes: &[u8]) -> Result<(), io::Error> {
    let len = bytes.len() as u64;
    stream.write_all(&len.to_be_bytes())?;

    stream.write_all(bytes)?;
    Ok(())
}

fn receive_tcp(mut stream: &TcpStream) -> Result<Vec<u8>, io::Error> {
    let mut len_buf = [0u8; 8];
    stream.read_exact(&mut len_buf)?;
    let len = u64::from_be_bytes(len_buf);
    let len = usize::try_from(len).map_err(io::Error::other)?;

    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}
