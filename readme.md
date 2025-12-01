# IoT Encryption Lab Console

This project is a small Python prototype that simulates an IoT device
talking to a hub (controller) over an unreliable network. It is used to
compare two ways of encrypting messages:

- **single mode** – each IoT message is encrypted separately  
- **batch mode** – several messages are grouped and encrypted together

The prototype helps explore how these choices affect both **security**
(replay and tamper handling) and **delay** (encryption and decryption time).

---

## Research Question

> Does encrypting each IoT message individually provide better security
> than batch encryption while still keeping delay and performance at an
> acceptable level?

This question relates to the **Delay (D)** and **Confidentiality (C)**
aspects of the ABCDE characteristics for secure distributed systems.

---

## How the Model Works

The program is built around four main pieces:

1. **Config**
   - Stores all experiment settings.
   - Controls:
     - number of messages
     - batch size
     - payload size
     - probability of packet loss, tampering and replay
     - random seed for repeatable runs

2. **Device**
   - Represents a simple IoT sensor.
   - Creates fake payloads to stand in for sensor readings.
   - Encrypts data using a shared key and the Fernet cipher.
   - Can send messages in:
     - `single` mode (one token per message)
     - `batch` mode (one token per batch of messages)

3. **Hub**
   - Represents a smart home controller or cloud service.
   - Receives encrypted packets from the device.
   - Decrypts tokens and checks for replay by tracking IDs.
   - Counts how many messages are accepted or rejected.

4. **Network behaviour**
   - Encapsulated in the `deliver_packet` function.
   - Simulates:
     - packet loss
     - tampering with the encrypted token
     - replay of earlier packets
   - Uses probabilities from the config to add realistic problems
     seen in distributed systems.

For each run, the model records:

- total messages planned and delivered  
- delivery ratio  
- packets lost, tampered and replayed  
- decrypt failures  
- total and average encryption and decryption time (ms)

These metrics are printed in the console and also visualised with matplotlib.

---

## Requirements

- Python 3
- cryptography
- matplotlib

Install the extra libraries with:

```bash
pip install cryptography
pip install matplotlib
