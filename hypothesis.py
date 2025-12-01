"""
Requires:
    pip install cryptography 
    pip install matplotlib 
( if not installed already))    
"""
import random
import time
import statistics
from cryptography.fernet import Fernet, InvalidToken
import matplotlib.pyplot as plt
"""
This class holds all the main settings for the simulation.
customise how many messages are sent, how big they are,
and how likely it is to lose, tamper, or replay a packet.
If someone want to tune the experiment, one can edit values here.
"""
class Config:
    def __init__(self):
        self.num_messages = 200
        self.payload_size = 128
        self.batch_size = 10
        self.packet_loss_prob = 0.05
        self.tamper_prob = 0.05
        self.replay_prob = 0.05
        self.seed = 42
"""
This class is central controller or hub in a smart home.
It receives encrypted packets from the device tries to decrypt them
and keeps track of which messages or batches it has already seen.
This helps it detect replay attacks and count which messages arrived safely.
"""
class Hub:
    def __init__(self, key):
        self.fernet = Fernet(key)
        self.seen_message_ids = set()
        self.seen_batch_ids = set()

    """
This function tries to decrypt one encrypted token and measures how long it took.
It returns two things: a flag saying if decrypt was okay or not,
and the time taken in seconds so we can use it in timing results later.
"""
    def decrypt_token(self, token):
        start = time.perf_counter()
        try:
            _ = self.fernet.decrypt(token)
            ok = True
        except InvalidToken:
            ok = False
        end = time.perf_counter()
        return ok, end - start
    """
This function receives a packet from the network and processes it.
It checks if the packet is from single-message mode or batch mode,
detects replays using IDs, tries to decrypt, and updates all the counters.
If something goes wrong, it increases the failure numbers instead of accepting the data.
"""
    def handle_packet(self, packet, metrics):
        mode = packet.get("mode")
        metrics["packets_received"] += 1

        if mode == "single":
            msg_id = packet["msg_id"]
            if msg_id in self.seen_message_ids:
                metrics["replay_detected"] += 1
                return
            self.seen_message_ids.add(msg_id)
            ok, dt = self.decrypt_token(packet["token"])
            metrics["decrypt_times"].append(dt)
            if not ok:
                metrics["decrypt_failures"] += 1
                return
            metrics["messages_ok"] += 1

        elif mode == "batch":
            batch_id = packet["batch_id"]
            if batch_id in self.seen_batch_ids:
                metrics["replay_detected"] += 1
                return
            self.seen_batch_ids.add(batch_id)
            ok, dt = self.decrypt_token(packet["token"])
            metrics["decrypt_times"].append(dt)
            if not ok:
                metrics["decrypt_failures"] += packet["message_count"]
                return
            metrics["messages_ok"] += packet["message_count"]
        else:
            metrics["unknown_packets"] += 1
"""
This class represents the IoT device that sends data to the hub.
It creates fake sensor payloads, encrypts them with the shared key,
and prepares all the tracking metrics used to evaluate each mode.
The same device object can be used for single-message or batch mode.
"""
class Device:
    def __init__(self, key, cfg):
        self.fernet = Fernet(key)
        self.cfg = cfg
    """
This function creates a simple fake payload for one message.
Right now it just makes a block of A bytes, but in a real system
this could be sensor readings or any other device data.
"""    
    def fake_payload(self):
        return b"A" * self.cfg.payload_size
    """
This function does the actual encryption work for one piece of data.
It measures how long the encryption takes, saves that time into the metrics list,
and returns the encrypted token that will be sent over the network.
"""
    def encrypt_payload(self, data, metrics):
        start = time.perf_counter()
        token = self.fernet.encrypt(data)
        end = time.perf_counter()
        metrics["encrypt_times"].append(end - start)
        return token
    """
This function builds a fresh dictionary to hold all metric values for one run.
It sets counters for messages, packets, attacks, and timing lists,
so we have a clean starting point before sending anything.
"""
    def base_metrics(self, mode_name):
        return {
            "mode": mode_name,
            "messages_total": self.cfg.num_messages,
            "messages_ok": 0,
            "packets_received": 0,
            "packets_lost": 0,
            "packets_tampered": 0,
            "replay_injected": 0,
            "replay_detected": 0,
            "decrypt_failures": 0,
            "unknown_packets": 0,
            "encrypt_times": [],
            "decrypt_times": [],
        }
    """
This function simulates the 'single' mode where each message is encrypted by itself.
It loops over all planned messages, encrypts them one by one,
sends them through the network, and collects results in the metrics dictionary.
At the end it returns all recorded numbers for this mode.
"""
    def send_single_mode(self, hub, cfg):
        metrics = self.base_metrics("single")
        random.seed(cfg.seed)
        history = []

        for msg_id in range(cfg.num_messages):
            payload = self.fake_payload()
            token = self.encrypt_payload(payload, metrics)
            packet = {"mode": "single", "msg_id": msg_id, "token": token}
            history.append(packet)
            deliver_packet(packet, history, hub, cfg, metrics)

        return metrics
    """
This function simulates the 'batch' mode where several messages are grouped together.
It builds small batches of payloads, joins them into one big block,
encrypts the block, and sends it as a single packet.
All delivery and timing stats for batch mode are stored and then returned.
"""
    def send_batch_mode(self, hub, cfg):
        metrics = self.base_metrics("batch")
        random.seed(cfg.seed)
        history = []
        batch_id = 0
        count = 0

        while count < cfg.num_messages:
            batch_payloads = []
            local_count = 0
            while local_count < cfg.batch_size and count < cfg.num_messages:
                batch_payloads.append(self.fake_payload())
                local_count += 1
                count += 1
            joined = b"|".join(batch_payloads)
            token = self.encrypt_payload(joined, metrics)
            packet = {
                "mode": "batch",
                "batch_id": batch_id,
                "message_count": local_count,
                "token": token,
            }
            batch_id += 1
            history.append(packet)
            deliver_packet(packet, history, hub, cfg, metrics)

        return metrics
"""
This function acts like a tiny, unreliable network layer.
It may drop the packet, tamper with the encrypted token, or replay an old packet,
based on the random probabilities from the configuration.
Whatever survives is finally passed to the hub for decryption and checks.
"""
def deliver_packet(packet, history, hub, cfg, metrics):
    if random.random() < cfg.packet_loss_prob:
        metrics["packets_lost"] += 1
        return

    active = dict(packet)

    if "token" in active and random.random() < cfg.tamper_prob:
        token_bytes = bytearray(active["token"])
        if len(token_bytes) > 0:
            index = random.randint(0, len(token_bytes) - 1)
            token_bytes[index] ^= 1
        active["token"] = bytes(token_bytes)
        metrics["packets_tampered"] += 1

    if history and random.random() < cfg.replay_prob:
        replay_packet = random.choice(history)
        metrics["replay_injected"] += 1
        hub.handle_packet(replay_packet, metrics)

    hub.handle_packet(active, metrics)
"""
This function takes the raw metrics collected during a run
and converts them into a summary with totals and averages.
It calculates delivery ratio, total and average encrypt/decrypt times,
and returns everything in one easy-to-read dictionary.
"""
def summarise(metrics):
    enc_times = metrics["encrypt_times"]
    dec_times = metrics["decrypt_times"]

    if enc_times:
        total_enc = sum(enc_times)
        avg_enc = statistics.mean(enc_times)
    else:
        total_enc = 0.0
        avg_enc = 0.0

    if dec_times:
        total_dec = sum(dec_times)
        avg_dec = statistics.mean(dec_times)
    else:
        total_dec = 0.0
        avg_dec = 0.0

    if metrics["messages_total"] > 0:
        delivery = float(metrics["messages_ok"]) / float(metrics["messages_total"])
    else:
        delivery = 0.0

    summary = {
        "mode": metrics["mode"],
        "messages_total": metrics["messages_total"],
        "messages_ok": metrics["messages_ok"],
        "delivery_ratio": delivery,
        "packets_received": metrics["packets_received"],
        "packets_lost": metrics["packets_lost"],
        "packets_tampered": metrics["packets_tampered"],
        "replay_injected": metrics["replay_injected"],
        "replay_detected": metrics["replay_detected"],
        "decrypt_failures": metrics["decrypt_failures"],
        "total_encrypt_ms": total_enc * 1000.0,
        "total_decrypt_ms": total_dec * 1000.0,
        "avg_encrypt_ms": avg_enc * 1000.0,
        "avg_decrypt_ms": avg_dec * 1000.0,
    }
    return summary
"""
This function prints a neat text block for one mode (single or batch).
It shows how many messages were planned, how many arrived,
how many packets were lost or tampered, and all timing stats in milliseconds.
You can use this printed block directly in screenshots or logs.
"""
def print_block(title, summary):
    line = "-" * 46
    print("")
    print(line)
    print(":: MODE :: {}".format(title.upper()))
    print(line)
    print("messages planned : {}".format(summary["messages_total"]))
    print("messages delivered : {}".format(summary["messages_ok"]))
    print("delivery ratio : {}".format(format(summary["delivery_ratio"], ".3f")))
    print("packets received : {}".format(summary["packets_received"]))
    print("packets lost : {}".format(summary["packets_lost"]))
    print("packets tampered : {}".format(summary["packets_tampered"]))
    print("replay packets injected : {}".format(summary["replay_injected"]))
    print("replay events detected : {}".format(summary["replay_detected"]))
    print("decrypt failures : {}".format(summary["decrypt_failures"]))
    print("total encrypt time ms : {}".format(format(summary["total_encrypt_ms"], ".3f")))
    print("total decrypt time ms : {}".format(format(summary["total_decrypt_ms"], ".3f")))
    print("average encrypt time ms : {}".format(format(summary["avg_encrypt_ms"], ".3f")))
    print("average decrypt time ms : {}".format(format(summary["avg_decrypt_ms"], ".3f")))
    print(line)
"""
This function prints a quick comparison between the two modes.
It highlights which mode has better delivery, faster encryption and decryption,
and stronger replay detection based on the summary dictionaries passed in.
It is a simple way to see which approach looks better overall.
"""
def print_compare(a, b):
    print("")
    print(">>>> QUICK VIEW BETWEEN MODES <<<<")
    print("mode one label : {}".format(a["mode"]))
    print("mode two label : {}".format(b["mode"]))
    print("better delivery mode : {}".format(
        a["mode"] if a["delivery_ratio"] >= b["delivery_ratio"] else b["mode"]
    ))
    print("faster total encrypt mode : {}".format(
        a["mode"] if a["total_encrypt_ms"] <= b["total_encrypt_ms"] else b["mode"]
    ))
    print("faster total decrypt mode : {}".format(
        a["mode"] if a["total_decrypt_ms"] <= b["total_decrypt_ms"] else b["mode"]
    ))
    print("higher replay detection mode : {}".format(
        a["mode"] if a["replay_detected"] >= b["replay_detected"] else b["mode"]
    ))
    print(">>>> END VIEW <<<<")
"""
This function draws two simple graphs for one mode using matplotlib.
First it shows a pie chart of delivered vs not delivered messages.
Then it shows a bar chart of total encrypt time and total decrypt time in milliseconds.
These graphs are useful as visual evidence for the experiment in the report.
"""
def show_single_graph(summary):
    labels = ["delivered", "not delivered"]
    delivered = summary["messages_ok"]
    not_delivered = summary["messages_total"] - summary["messages_ok"]
    sizes = [delivered, not_delivered]
    plt.figure()
    plt.title("delivery overview for mode {}".format(summary["mode"]))
    plt.pie(sizes, labels=labels, autopct="%1.1f%%", startangle=90)
    plt.axis("equal")
    plt.tight_layout()
    plt.show()

    x = ["encrypt", "decrypt"]
    y = [summary["total_encrypt_ms"], summary["total_decrypt_ms"]]
    plt.figure()
    plt.title("timing summary for mode {}".format(summary["mode"]))
    positions = [0, 1]
    plt.bar(positions, y)
    plt.xticks(positions, x)
    plt.ylabel("time in ms")
    plt.tight_layout()
    plt.show()
"""
This function draws a side-by-side bar chart to compare both modes.
It plots delivery ratio, total encrypt time, and total decrypt time
for single mode and batch mode next to each other.
This makes it easy to visually explain the trade-offs between the two designs.
"""
def show_compare_graph(summary_a, summary_b):
    labels = ["delivery", "encrypt ms", "decrypt ms"]
    values_a = [
        summary_a["delivery_ratio"],
        summary_a["total_encrypt_ms"],
        summary_a["total_decrypt_ms"],
    ]
    values_b = [
        summary_b["delivery_ratio"],
        summary_b["total_encrypt_ms"],
        summary_b["total_decrypt_ms"],
    ]
    positions = [0, 1, 2]
    width = 0.35

    plt.figure()
    left = [p - width / 2.0 for p in positions]
    right = [p + width / 2.0 for p in positions]
    plt.bar(left, values_a, width=width, label=summary_a["mode"])
    plt.bar(right, values_b, width=width, label=summary_b["mode"])
    plt.xticks(positions, labels)
    plt.ylabel("value")
    plt.title("mode comparison view")
    plt.legend()
    plt.tight_layout()
    plt.show()
"""
This function runs only the single-message encryption scenario once.
It sets up a fresh key, hub, and device, sends all messages in single mode,
prints the text summary, and then shows the graphs for this one mode.
"""
def run_single_mode(cfg):
    key = Fernet.generate_key()
    hub = Hub(key)
    device = Device(key, cfg)
    metrics = device.send_single_mode(hub, cfg)
    summary = summarise(metrics)
    print_block("single", summary)
    show_single_graph(summary)
"""
This function runs only the batch encryption scenario once.
It creates a new key, hub, and device, sends all messages in batch mode,
prints the summary block, and then displays the graphs for that mode.
"""
def run_batch_mode(cfg):
    key = Fernet.generate_key()
    hub = Hub(key)
    device = Device(key, cfg)
    metrics = device.send_batch_mode(hub, cfg)
    summary = summarise(metrics)
    print_block("batch", summary)
    show_single_graph(summary)
"""
This function runs both single-message and batch modes back to back.
It uses the same key for both, collects separate metrics,
prints summary blocks for each mode, shows a quick text comparison,
and finally draws a combined comparison graph using matplotlib.
"""
def run_both_modes(cfg):
    key = Fernet.generate_key()
    hub_a = Hub(key)
    hub_b = Hub(key)
    device = Device(key, cfg)
    metrics_a = device.send_single_mode(hub_a, cfg)
    metrics_b = device.send_batch_mode(hub_b, cfg)
    summary_a = summarise(metrics_a)
    summary_b = summarise(metrics_b)
    print_block("single", summary_a)
    print_block("batch", summary_b)
    print_compare(summary_a, summary_b)
    show_compare_graph(summary_a, summary_b)
"""
This function prints the simple text menu for the console program.
It shows the user the available options so they can choose which experiment to run
or exit the tool when they are finished.
"""
def show_menu():
    print("")
    print(" IoT ENCRYPTION LAB CONSOLE ")
    print("1. run single-message encryption mode")
    print("2. run batch encryption mode")
    print("3. run both modes and compare")
    print("4. quit")
"""
This function is the main loop of the program.
It keeps showing the menu, reads the user choice from the console,
runs the selected experiment function, and stops only when the user chooses to quit.
"""
def main():
    cfg = Config()
    while True:
        show_menu()
        choice = input("select choice (1-4) : ").strip() if hasattr(__builtins__, "raw_input") else input("select choice (1-4) : ").strip()
        if choice == "1":
            run_single_mode(cfg)
        elif choice == "2":
            run_batch_mode(cfg)
        elif choice == "3":
            run_both_modes(cfg)
        elif choice == "4":
            print("session closed.")
            break
        else:
            print("unknown option, try again.")
if __name__ == "__main__":
    main()
