mod constants;

use std::sync::mpsc;
use std::time::Duration;

use libsession::events::namespace;
use libsession::{GroupAdmin, Identity, Poller, UserGroups, extract_body, hex_decode, decrypt_incoming};

use constants::PREFIX;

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
    let allowed_sender = std::env::var("ALLOWED_SENDER").expect("ALLOWED_SENDER not set in .env");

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

    // Fetch owned group keys from the network
    let user_groups = match UserGroups::from_network(&identity) {
        Ok(ug) => ug,
        Err(e) => {
            eprintln!("Failed to fetch groups from network: {e}");
            return;
        }
    };

    let owned = user_groups
        .groups()
        .into_iter()
        .find(|g| g.have_secretkey)
        .expect("no owned group found");

    // Group ID is "03" + 64 hex chars of the 32-byte pubkey
    let group_pubkey: [u8; 32] = hex_decode(&owned.id[2..])
        .expect("invalid group id")
        .try_into()
        .expect("group pubkey must be 32 bytes");

    let group_secret: [u8; 64] = owned.secretkey.expect("owned group missing secretkey");

    let mut group = GroupAdmin::new(&identity.ed25519_secret, &group_pubkey, &group_secret)
        .expect("failed to init GroupAdmin");
    // Initial rekey is required once after GroupAdmin::new before any operations.
    group.rekey().expect("failed to perform initial group rekey");

    // Channel: poller callback (background thread) → main thread (GroupAdmin is !Send)
    let (tx, rx) = mpsc::channel::<String>();

    let ed25519_secret = identity.ed25519_secret;
    let allowed_sender_closure = allowed_sender.clone();

    let mut poller = Poller::new(&identity);
    poller.set_interval(Duration::from_secs(3));
    poller.set_namespaces(vec![namespace::DEFAULT]);

    poller.on_message(move |msg| {
        let Some((sender, plaintext)) = decrypt_incoming(&msg.data, &ed25519_secret) else {
            return;
        };

        if sender != allowed_sender_closure {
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
        "Bot started. Listening for commands from {allowed_sender}...\n\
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
