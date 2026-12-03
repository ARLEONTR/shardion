//! CofferGuard ESP32-S3 Smart-Safe Reference Firmware Blueprint
//!
//! Hardware architecture:
//! - MCU: Espressif ESP32-S3 (dual-core Xtensa LX7, hardware RNG + SHA-256 accelerator)
//! - Radio: BLE 5.0 GATT Server advertising CofferGuard Service UUID `7C3F0001-4A51-4E6A-9C71-2A00C0FFE001`
//! - Display: 128x64 I2C OLED (SSD1306) displaying single-use challenge nonce + quorum progress (`1/2`, `2/2`)
//! - Actuator: Opto-isolated MOSFET driving 12V electromagnetic solenoid latch on GPIO 14
//!
//! Zero-Trust Invariant:
//! This enclosure stores ONLY public verification shares `Y_1..Y_n` in NVS flash — NEVER any secret
//! share or master key. Physically dumping the ESP32-S3 flash yields 0 bits of secret material.
//!
//! This blueprint compiles and runs natively on host (mocking GPIO/OLED/BLE) and maps 1-to-1
//! onto `esp-idf-hal` + `esp32-nimble` when cross-compiled with `--target xtensa-esp32s3-espidf`.

use pats_core_rs::{hash_to_point, point_to_hex, DleqProof, LockError, PartialUnlock, PhysicalLockVerifier};
use serde::Deserialize;

pub const COFFERGUARD_BLE_SERVICE_UUID: &str = "7C3F0001-4A51-4E6A-9C71-2A00C0FFE001";
pub const COFFERGUARD_BLE_TX_CHAR_UUID: &str = "7C3F0002-4A51-4E6A-9C71-2A00C0FFE001";
pub const COFFERGUARD_BLE_RX_CHAR_UUID: &str = "7C3F0003-4A51-4E6A-9C71-2A00C0FFE001";
pub const SOLENOID_GPIO_PIN: u8 = 14;
pub const UNLOCK_PULSE_MS: u64 = 5_000;

/// Hardware abstraction trait implemented by `esp-idf-hal` on ESP32-S3 or mocked on host.
pub trait SafeHardwareHal {
    fn oled_render(&mut self, line1: &str, line2: &str);
    fn actuate_solenoid_ms(&mut self, gpio_pin: u8, duration_ms: u64);
    fn beep_status(&mut self, ok: bool);
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleUnlockPacket {
    pub action_id: String,
    pub action_hash: String,
    pub partials: Vec<BlePartialInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlePartialInput {
    pub participant_id: String,
    pub index: u32,
    pub partial_point_hex: String,
    pub dleq_proof: BleDleqInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BleDleqInput {
    pub r1_hex: String,
    pub r2_hex: String,
    pub s_hex: String,
}

pub struct SmartSafeController<H: SafeHardwareHal> {
    verifier: PhysicalLockVerifier,
    hal: H,
}

impl<H: SafeHardwareHal> SmartSafeController<H> {
    pub fn new(verifier: PhysicalLockVerifier, mut hal: H) -> Self {
        hal.oled_render("COFFERGUARD LOCKED", "BLE GATT Ready (0 secrets)");
        Self { verifier, hal }
    }

    /// Invoked by the BLE GATT RX characteristic write handler when a JSON packet arrives
    /// over `7C3F0003-4A51-4E6A-9C71-2A00C0FFE001`.
    pub fn handle_ble_rx_packet(&mut self, json_bytes: &[u8]) -> Result<String, LockError> {
        let pkt: BleUnlockPacket =
            serde_json::from_slice(json_bytes).map_err(|_| LockError::InvalidPoint)?;

        let partials: Vec<PartialUnlock> = pkt
            .partials
            .into_iter()
            .map(|p| PartialUnlock {
                participant_id: p.participant_id,
                index: p.index,
                partial_point_hex: p.partial_point_hex,
                dleq_proof: DleqProof {
                    r1_hex: p.dleq_proof.r1_hex,
                    r2_hex: p.dleq_proof.r2_hex,
                    s_hex: p.dleq_proof.s_hex,
                },
            })
            .collect();

        match self
            .verifier
            .verify_action_unlock(&pkt.action_id, &pkt.action_hash, &partials)
        {
            Ok(res) => {
                let approvers_line = format!("By: {}", res.approvers.join("+"));
                self.hal.oled_render("UNLOCKED (DLEQ OK)", &approvers_line);
                self.hal.beep_status(true);
                self.hal.actuate_solenoid_ms(SOLENOID_GPIO_PIN, UNLOCK_PULSE_MS);
                Ok(res.combined_token_hex)
            }
            Err(err) => {
                self.hal.oled_render("ACCESS DENIED", "Invalid ZKP / Replay");
                self.hal.beep_status(false);
                Err(err)
            }
        }
    }
}

struct HostMockHal;

impl SafeHardwareHal for HostMockHal {
    fn oled_render(&mut self, line1: &str, line2: &str) {
        println!("[OLED 128x64] {line1} | {line2}");
    }
    fn actuate_solenoid_ms(&mut self, gpio_pin: u8, duration_ms: u64) {
        println!("[GPIO {gpio_pin}] SOLENOID ENERGIZED FOR {duration_ms}ms -> LATCH OPEN");
    }
    fn beep_status(&mut self, ok: bool) {
        println!("[BUZZER] {}", if ok { "2x short chime (OK)" } else { "1x long buzz (DENY)" });
    }
}

fn main() {
    println!("CofferGuard ESP32-S3 Smart-Safe Reference Firmware Blueprint");
    println!("BLE Service UUID : {COFFERGUARD_BLE_SERVICE_UUID}");
    println!("BLE TX Notify    : {COFFERGUARD_BLE_TX_CHAR_UUID}");
    println!("BLE RX Write     : {COFFERGUARD_BLE_RX_CHAR_UUID}");

    // Demo boot using valid compressed NIST P-256 public verification points (zero secrets!)
    let pub_phone = point_to_hex(&hash_to_point(b"cg-esp32-demo", b"phone").unwrap()).unwrap();
    let pub_laptop = point_to_hex(&hash_to_point(b"cg-esp32-demo", b"laptop").unwrap()).unwrap();
    let verifier = PhysicalLockVerifier::new(
        "safe-cage-04".to_string(),
        2,
        &[
            ("phone".to_string(), 1, pub_phone),
            ("laptop".to_string(), 2, pub_laptop),
        ],
    )
    .expect("valid NIST P-256 public shares for smoke boot");

    let _controller = SmartSafeController::new(verifier, HostMockHal);
    println!("Ready for offline BLE/NFC Chaum-Pedersen DLEQ unlock packets.");
}
