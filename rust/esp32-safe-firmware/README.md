# CofferGuard ESP32-S3 Smart-Safe Reference Firmware Blueprint

Hardware reference design for an **offline, zero-PKI, $(t, n)$ threshold physical smart safe / server-rack cage lock** powered by [`pats-core-rs`](../pats-core-rs).

## Why This Matters
- **Zero Secrets in Enclosure Flash:** The ESP32-S3 stores *only* the group's compressed NIST P-256 public shares (`Y_1..Y_n`) and threshold `t`. Extracting flash memory reveals **0 bits** of any custodian's secret share or master key.
- **Zero Internet / Zero Cloud:** Custodians walk up to the safe with their phones (`CofferGuard Mobile`), verify physical proximity (BLE + optional UWB <= 1.5m), and transmit Chaum-Pedersen DLEQ partial authorizations over BLE GATT.
- **Replay-Proof:** Every unlock attempt is bound to a fresh `action_id` / hardware RNG challenge nonce displayed on the 128×64 OLED and tracked inside `PhysicalLockVerifier::used_nonces`.

## Hardware Bill of Materials (BOM)
| Component | Specification | Purpose |
| :--- | :--- | :--- |
| **MCU** | Espressif ESP32-S3-WROOM-1 | BLE 5.0 GATT server + P-256 DLEQ verifier |
| **Display** | 0.96" SSD1306 I2C OLED (128×64) | Displays challenge nonce & quorum status (`1/2`, `2/2`) |
| **Actuator** | 12V Solenoid Lock + Opto-isolated MOSFET on `GPIO 14` | Energized for 5s only after `verify_action_unlock` returns `Ok` |
| **Buzzer** | Passive Piezo on `GPIO 15` | Audible confirm / tamper alert |

## BLE GATT Profile (Matches Mobile `CofferGuardBlePeripheral`)
- **Service UUID:** `7C3F0001-4A51-4E6A-9C71-2A00C0FFE001`
- **TX Characteristic (Notify — Safe → Phone):** `7C3F0002-4A51-4E6A-9C71-2A00C0FFE001` (broadcasts single-use challenge nonce)
- **RX Characteristic (Write — Phone → Safe):** `7C3F0003-4A51-4E6A-9C71-2A00C0FFE001` (accepts JSON `BleUnlockPacket`)

## Host Verification & Firmware Build
```bash
# Run host smoke test (uses real pats-core-rs P-256 DLEQ verifier + mock HAL)
cargo run --manifest-path rust/esp32-safe-firmware/Cargo.toml

# Cross-compile for ESP32-S3 (requires espup / xtensa-esp32s3-espidf toolchain)
# Swap HostMockHal for esp-idf-hal GPIO + esp32-nimble GATT callbacks
```
