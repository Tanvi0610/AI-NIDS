import pyshark
import time
import numpy as np
from collections import defaultdict
from sklearn.ensemble import IsolationForest

# ===== ALERT LOGGING =====
def log_alert(flow_id, attack_type, severity, explanation):
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    reason_text = " | ".join(explanation) if explanation else "Traffic deviates from baseline"
    entry = (
        f"{timestamp} | ALERT | {severity}\n"
        f"Flow: {flow_id}\n"
        f"Details: {attack_type} | {reason_text}\n"
        f"{'-'*60}\n"
    )
    with open("alerts.log", "a", encoding="utf-8") as f:
        f.write(entry)
    print(f"[{severity}] {attack_type} — {flow_id[0]} -> {flow_id[1]}")


# ===== ATTACK CLASSIFIER =====
# Returns (attack_type, severity) based on flow features + baseline
def classify_attack(features, baseline_mean, flow_id):
    duration, pkt_count, byte_count, avg_pkt_size, pkt_rate = features
    src_ip, dst_ip, src_port, dst_port, protocol = flow_id

    b_dur, b_pkt, b_byte, b_avg, b_rate = baseline_mean

    # Ratios vs baseline (guard against zero)
    r_rate  = pkt_rate     / b_rate  if b_rate  > 0 else 1
    r_byte  = byte_count   / b_byte  if b_byte  > 0 else 1
    r_pkt   = pkt_count    / b_pkt   if b_pkt   > 0 else 1
    r_avg   = avg_pkt_size / b_avg   if b_avg   > 0 else 1
    r_dur   = duration     / b_dur   if b_dur   > 0 else 1

    # Common ports
    BRUTE_PORTS  = {"22", "23", "21", "3389", "5900", "25", "110", "143"}
    DNS_PORT     = "53"
    NTP_PORT     = "123"

    # --- Classification rules (ordered by specificity) ---

    # 1. UDP Flood / DDoS Amplification (DNS/NTP)
    if protocol == "UDP" and dst_port in {DNS_PORT, NTP_PORT} and r_rate > 5:
        return "UDP Amplification / DDoS", "CRITICAL"

    # 2. SYN Flood — high rate, tiny packets, TCP
    if protocol == "TCP" and r_rate > 4 and r_avg < 0.4:
        return "SYN Flood / DoS", "CRITICAL"

    # 3. Port Scan — many small packets, low bytes per packet
    if avg_pkt_size < 80 and r_pkt > 2 and r_avg < 0.5:
        return "Port Scan / Reconnaissance", "HIGH"

    # 4. Brute Force — repeated connections to auth ports
    if dst_port in BRUTE_PORTS and r_pkt > 3 and r_rate > 3:
        return "Brute Force Attack", "HIGH"

    # 5. Data Exfiltration — large bytes, long duration, low rate
    if r_byte > 3 and r_dur > 2 and r_rate < 1.5:
        return "Data Exfiltration", "HIGH"

    # 6. C2 Beaconing — very regular, low-volume, long-duration flows
    if r_dur > 3 and r_pkt < 1.5 and r_rate < 0.8:
        return "C2 Beaconing / Backdoor", "HIGH"

    # 7. Slow Loris / Slow HTTP — long duration, very low rate
    if protocol == "TCP" and r_dur > 4 and pkt_rate < 1.0:
        return "Slow Loris / Slow HTTP Attack", "MEDIUM"

    # 8. Traffic Flood / DoS (generic high rate)
    if r_rate > 3 or r_pkt > 3:
        severity = "CRITICAL" if r_rate > 8 else "HIGH"
        return "Traffic Flood / DoS", severity

    # 9. Large Payload Anomaly
    if r_byte > 5 and r_avg > 2:
        return "Large Payload / Possible Exfiltration", "MEDIUM"

    # 10. Scan / Probe (generic small packets)
    if avg_pkt_size < 100 and r_avg < 0.5:
        return "Network Scan / Probe", "MEDIUM"

    # 11. Unknown anomaly
    return "Unknown Anomaly", "LOW"


# ===== BASELINE SETTINGS =====
baseline_data = []
baseline_size = 10
model = IsolationForest(contamination=0.05, random_state=42)
trained = False
baseline_mean = None

# ===== FLOW STORAGE =====
flows = defaultdict(lambda: {
    "start_time": time.time(),
    "packet_count": 0,
    "byte_count": 0
})

# Dedup: track last alert time per flow to avoid flooding
last_alert_time = {}
ALERT_COOLDOWN = 15  # seconds between repeated alerts for same flow

# ===== LIVE CAPTURE =====
capture = pyshark.LiveCapture(interface='Wi-Fi')
print("Capturing traffic... (Learning baseline first)")

for packet in capture.sniff_continuously():
    try:
        if 'IP' not in packet:
            continue

        src_ip = packet.ip.src
        dst_ip = packet.ip.dst
        protocol = packet.transport_layer

        if not protocol:
            continue

        src_port = packet[protocol].srcport
        dst_port = packet[protocol].dstport
        flow_id = (src_ip, dst_ip, src_port, dst_port, protocol)
        flow = flows[flow_id]

        flow["packet_count"] += 1
        flow["byte_count"] += int(packet.length)
        duration = time.time() - flow["start_time"]

        if duration <= 5:
            continue

        avg_pkt_size = flow["byte_count"] / flow["packet_count"]
        pkt_rate = flow["packet_count"] / duration

        features = [duration, flow["packet_count"], flow["byte_count"], avg_pkt_size, pkt_rate]

        # --- Baseline learning ---
        if not trained:
            baseline_data.append(features)
            print(f"Learning baseline... ({len(baseline_data)}/{baseline_size})")
            if len(baseline_data) >= baseline_size:
                model.fit(baseline_data)
                baseline_mean = np.array(baseline_data).mean(axis=0)
                trained = True
                print("Baseline learned. AI detection ACTIVE.\n")

        # --- Detection ---
        else:
            prediction = model.predict([features])

            if prediction[0] == -1:
                # Cooldown check
                now = time.time()
                if now - last_alert_time.get(flow_id, 0) < ALERT_COOLDOWN:
                    flows[flow_id] = {"start_time": time.time(), "packet_count": 0, "byte_count": 0}
                    continue
                last_alert_time[flow_id] = now

                attack_type, severity = classify_attack(features, baseline_mean, flow_id)

                # XAI explanation
                feature_names = ["Duration", "Packet count", "Byte count", "Avg packet size", "Packet rate"]
                explanation = []
                for i, (cur, norm) in enumerate(zip(features, baseline_mean)):
                    if norm > 0:
                        ratio = cur / norm
                        if ratio > 2:
                            explanation.append(f"{feature_names[i]} is {ratio:.1f}x higher than normal")
                        elif ratio < 0.5:
                            explanation.append(f"{feature_names[i]} is much lower than normal")

                log_alert(flow_id, attack_type, severity, explanation)
            else:
                print(f"NORMAL — {flow_id[0]} -> {flow_id[1]}")

        # Reset flow window
        flows[flow_id] = {"start_time": time.time(), "packet_count": 0, "byte_count": 0}

    except AttributeError:
        continue
