<!-- readme-gen:start:hero -->
# R02Ring

**Health tracking and gesture control for the Colmi R02 smart ring.** The iPhone app syncs heart rate, steps, and sleep. On supported custom firmware, a Gesture session streams motion to the phone, where a Core ML model recognizes flicks, snaps, double claps, and waves. A right flick can skip a track and a snap can return the ring to Health mode.

![Product illustration of a black Colmi R02 smart ring with its inner optical sensor illuminated](docs/images/r02-ring.jpg)

[![License](https://img.shields.io/badge/license-MIT-blue)](LICENSE) [![iOS](https://img.shields.io/badge/iOS-17%2B-blue)](ios/R02Ring.xcodeproj) [![Model](https://img.shields.io/badge/model-Core%20ML%20%2F%20PyTorch-green)](docs/GESTURE_MODEL_V2.md)
<!-- readme-gen:end:hero -->

<!-- readme-gen:start:architecture -->
## From ring to phone

```mermaid
flowchart LR
    R[Colmi R02] --> H[Health mode]
    H -->|BLE history sync| A[Heart rate, steps and sleep]
    A --> S[Local iPhone storage and CSV export]
    R --> G[Gesture mode]
    G -->|25 Hz accelerometer stream| M[Core ML classifier on iPhone]
    M --> E[Gesture and direction]
    E --> U[Mapped action and event log]
```

| Mode | What you can do |
| --- | --- |
| **Health** | Pair a stock ring, import its recorded history, and take a live heart-rate reading. The app stores readings locally and exports them as CSV from Settings. |
| **Gestures** | Start a session on a compatible ring and calibrate with your fingers pointing down. Map single and double flicks in four directions, snaps, double claps, and waves to actions in the Gestures tab. |
| **Custom firmware** | The RT12COL firmware starts in Health mode. The app requests a time-limited Gesture session and renews it while tracking. Stopping the session or letting the lease expire returns the ring to Health. |

Firmware support depends on the exact board and installed revision. A cross-family **firmware adapter** (`whip/fwadapter/`) writes each firmware feature once, applies it to every supported family by code pattern, and proves each build offline before it can be flashed. On an RT02CR ring (`R02_D507`) its build `3.12.95` streams 25.01 Hz with 0.49 % loss and no frozen samples. RT12COL V6–V10 switch between Health and Gesture on the ring; ring-sent keyboard HID gave no working phone control. **New to the project? [Start here](docs/START_HERE.md).** · [Firmware adapter](docs/UNIFIED_ADAPTER_PHASE2.md) · [RT12COL record](docs/RT12COL_FIRMWARE.md)
<!-- readme-gen:end:architecture -->

<!-- readme-gen:start:quick-start -->
## Try it

**On iPhone.** Open [R02Ring.xcodeproj](ios/R02Ring.xcodeproj) in Xcode, select the R02Ring scheme, choose your signing team, and run it on an iPhone with iOS 17 or later. Allow Bluetooth and select your ring by its advertised suffix. A stock ring can start with Health. The Gestures tab shows session and action availability for the connected firmware. [App implementation](ios/IMPLEMENTATION.md)

**On a computer.** From the repository root, use Python 3.11 to start the local ring console. NumPy and PyTorch run the bundled gesture checkpoint.

```sh
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m probe.serve
```

Open [the local console](http://127.0.0.1:8642) to view live motion, recognized gestures, and action mappings. For a terminal session, run `python -m probe.live`. Both write gesture events to `data/live/`.

**Without a ring.** Run the model, event-log and firmware-adapter tests with the same environment. They exercise the gesture model, the iOS/Python event format and every firmware build and proof offline.

```sh
python -m pytest -q tests/test_ios_event_log_contract.py tests/test_model.py
python -m pytest -q -n 10 --dist loadfile tests/test_fwadapter_*.py tests/test_flash.py
```
<!-- readme-gen:end:quick-start -->

<!-- readme-gen:start:model -->
## Gesture model

The classifier reads two seconds of accelerometer data at a time. Its nine input channels describe motion shape, scale, and direction. Overlapping predictions are grouped into a single event so one movement can trigger one action.

| Recorded evaluation | Result |
| --- | --- |
| Fixed test split | 101 of 102 prompted movements classified correctly |
| Physical RT12COL snap sessions | 12/15 snaps detected on V6 and 9/20 on V7 |
| Python and Core ML replay | 7,627 windows compared, maximum probability difference about 0.0000021 |

The prompted training data came from left-hand wear, mostly on the index and middle fingers. Accuracy on other wearers and hands, and the false-positive rate during all-day wear, are still open measurements. [Model evidence](docs/GESTURE_MODEL_V2.md) · [Sensor contract](docs/GESTURE_SIGNAL_CONTRACT.md)

| Work on | Start here |
| --- | --- |
| iPhone health sync, gesture sessions, and actions | [Swift app](ios/R02Ring) |
| Board-specific images and firmware history | [Firmware](firmware) · [Hardware measurements](docs/HARDWARE.md) |
| Gesture inference and training | [PyTorch checkpoint](data/model.pt) · [Core ML package](ios/R02Ring/Gesture/GestureClassifier.mlpackage) · [Training notebook](notebooks/training.ipynb) |
| Record and evaluate your own motion | [Collection guide](docs/COLLECTION.md) · [Command-line tools](probe) |
<!-- readme-gen:end:model -->

The separate coding-preference experiment, including the reward and evaluation harness and the proposed GRPO training stage, lives on [`trainin-GRPO`](https://github.com/akashanand617/R02Ring/tree/trainin-GRPO).

## Credits

The ring tooling builds on [tahnok’s Colmi R02 client](https://github.com/tahnok/colmi_r02_client), [Edge Impulse’s motion capture example](https://github.com/edgeimpulse/example-data-collection-colmi-r02), and [atc1441’s firmware research](https://github.com/atc1441/ATC_RF03_Ring). [MIT license](LICENSE)
