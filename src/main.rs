mod constants;

use std::ffi::CStr;
use std::sync::mpsc;
use std::time::Duration;

use libsession::events::namespace;
use libsession::{GroupAdmin, Identity, Poller};

use constants::{ALLOWED_SENDER, GROUP_PUBKEY_HEX, GROUP_SECRET_HEX, PREFIX};

// ── Protobuf structs for decoding incoming Content messages ─────────────────

#[derive(prost::Message)]
struct ProtoContent {
    #[prost(message, optional, tag = "1")]
    data_message: Option<ProtoDataMessage>,
}

#[derive(prost::Message)]
struct ProtoDataMessage {
    #[prost(string, optional, tag = "1")]
    body: Option<String>,
}

// ── FFI: session_decrypt_incoming from libsession-util ───────────────────────
// The static library is already linked transitively via the libsession crate.

unsafe extern "C" {
    /// Decrypts a DM ciphertext using the SessionProtocol.
    /// On success writes the sender's session ID (null-terminated, 67-byte buf)
    /// and allocates plaintext that the caller must free().
    fn session_decrypt_incoming(
        ciphertext_in: *const u8,
        ciphertext_len: usize,
        ed25519_privkey: *const u8,  // 64 bytes
        session_id_out: *mut u8,     // 67-byte output buffer
        plaintext_out: *mut *mut u8,
        plaintext_len: *mut usize,
    ) -> bool;

    fn free(ptr: *mut std::ffi::c_void);
}

// ── Helpers ──────────────────────────────────────────────────────────────────

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// Decrypt a raw swarm message using the receiver's ed25519 secret key.
/// Returns (sender_session_id, plaintext_bytes) on success.
fn decrypt_incoming(ciphertext: &[u8], ed25519_secret: &[u8; 64]) -> Option<(String, Vec<u8>)> {
    let mut session_id_buf = [0u8; 67];
    let mut plaintext_ptr: *mut u8 = std::ptr::null_mut();
    let mut plaintext_len: usize = 0;

    let ok = unsafe {
        session_decrypt_incoming(
            ciphertext.as_ptr(),
            ciphertext.len(),
            ed25519_secret.as_ptr(),
            session_id_buf.as_mut_ptr(),
            &mut plaintext_ptr,
            &mut plaintext_len,
        )
    };

    if !ok || plaintext_ptr.is_null() {
        return None;
    }

    let session_id = unsafe {
        CStr::from_ptr(session_id_buf.as_ptr() as *const i8)
            .to_string_lossy()
            .into_owned()
    };

    let plaintext = unsafe {
        std::slice::from_raw_parts(plaintext_ptr, plaintext_len).to_vec()
    };

    unsafe { free(plaintext_ptr as *mut std::ffi::c_void) };

    Some((session_id, plaintext))
}

/// Decode a protobuf Content message and extract the DataMessage body text.
fn extract_body(content_bytes: &[u8]) -> Option<String> {
    use prost::Message;
    let content = ProtoContent::decode(content_bytes).ok()?;
    content.data_message?.body
}

/// Parse `{PREFIX}invite <session_id>` from a message body.
/// Returns the target session ID on match, or None.
fn parse_invite_command(body: &str) -> Option<&str> {
    let after_prefix = body.strip_prefix(PREFIX)?;
    let target = after_prefix.strip_prefix("invite ")?.trim();
    if target.is_empty() {
        None
    } else {
        Some(target)
    }
}

// ── Main ─────────────────────────────────────────────────────────────────────

fn main() {
    dotenvy::dotenv().ok();

    let mnemonic = std::env::var("MNEMONIC").expect("MNEMONIC not set in .env");

    let identity = match Identity::from_mnemonic(mnemonic.trim()) {
        Ok(id) => {
            println!("Logged in as: {}", id.account_id);
            id
        }
        Err(e) => {
            eprintln!("Failed to recover identity: {e}");
            return;
        }
    };

    // Decode group keys from constants
    let group_pubkey: [u8; 32] = hex_decode(GROUP_PUBKEY_HEX)
        .expect("invalid GROUP_PUBKEY_HEX")
        .try_into()
        .expect("GROUP_PUBKEY_HEX must be 64 hex chars (32 bytes)");

    let group_secret: [u8; 64] = hex_decode(GROUP_SECRET_HEX)
        .expect("invalid GROUP_SECRET_HEX")
        .try_into()
        .expect("GROUP_SECRET_HEX must be 128 hex chars (64 bytes)");

    let mut group = GroupAdmin::new(&identity.ed25519_secret, &group_pubkey, &group_secret)
        .expect("failed to init GroupAdmin");
    // Initial rekey is required once after GroupAdmin::new before any operations.
    group.rekey().expect("failed to perform initial group rekey");

    // Channel: poller callback (background thread) → main thread (GroupAdmin is !Send)
    let (tx, rx) = mpsc::channel::<String>();

    let ed25519_secret = identity.ed25519_secret;

    let mut poller = Poller::new(&identity);
    poller.set_interval(Duration::from_secs(3));
    poller.set_namespaces(vec![namespace::DEFAULT]);

    poller.on_message(move |msg| {
        let Some((sender, plaintext)) = decrypt_incoming(&msg.data, &ed25519_secret) else {
            return;
        };

        if sender != ALLOWED_SENDER {
            return;
        }

        let Some(body) = extract_body(&plaintext) else {
            return;
        };

        let Some(target_id) = parse_invite_command(&body) else {
            return;
        };

        println!("Command received from {sender}: invite {target_id}");
        tx.send(target_id.to_string()).ok();
    });

    poller.on_error(|err| {
        eprintln!("[poll error] {err}");
    });

    if let Err(e) = poller.start() {
        eprintln!("Failed to start poller: {e}");
        return;
    }

    println!(
        "Bot started. Listening for commands from {ALLOWED_SENDER}...\n\
         Prefix: '{PREFIX}', expected command: {PREFIX}invite <session_id>"
    );

    // Process invite commands on the main thread (GroupAdmin holds raw C pointers, !Send)
    for target_id in rx {
        println!("Inviting {target_id} to group...");
        match group.invite(&target_id, false) {
            Ok(result) => {
                println!("  Invite prepared for {target_id}");
                println!("  rekey_message: {} bytes", result.rekey_message.as_bytes().len());
                if let Some(ks) = &result.key_supplement {
                    println!("  key_supplement: {} bytes", ks.len());
                }

                // TODO: Push result.rekey_message to the group swarm's GROUP_KEYS namespace.
                // TODO: Send a GroupUpdateInviteMessage to the invitee's personal swarm,
                //       including result.member_auth_data and result.admin_signature.

                if let Err(e) = group.mark_invite_sent(&target_id) {
                    eprintln!("  Failed to mark invite sent: {e}");
                } else {
                    println!("  Invite sent successfully for {target_id}");
                }
            }
            Err(e) => {
                eprintln!("  Failed to invite {target_id}: {e}");
            }
        }
    }
}
