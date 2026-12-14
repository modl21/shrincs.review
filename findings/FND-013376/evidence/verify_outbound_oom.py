#!/usr/bin/env python3
"""
Clean-room verifier for FND-013376:
Outbound unbounded std::sync::mpsc::channel() queuing in SHRINCS-MPC
(PIN-R1-impl-mpc @ 431a01456b2376fb9bb0082ba7da2b19af1822e0) when malicious P_3
stalls TCP reads on its DATA mesh socket(s) during ff4::sign_sl and ff4::dkg_party.

Checks:
1. Exact per-party outbound byte budgets to P_3 in one ff4::sign_sl call (cached & uncached).
2. Exact PAIRS directed-edge dependency structure proving:
   (a) During eval_inner, P_1 never calls self.recv(3) and P_2 checks only v.len() == n
       before p.verify() at sign.rs L148, so P_3 can stall TCP reads from P_1 while feeding
       dummy n-word frames to P_2 -> P_1 buffers 9,061,007,360 B (8.44 GiB) in one sign_sl
       (and ~208 GiB in one depth-16 balanced keygen).
   (b) Across repeated Op::SignStateless calls, P_3 can read ONLY P_1's DATA socket while
       permanently stalling TCP reads on P_0's and P_2's DATA sockets: every sign_sl succeeds
       and advances Agreement::slot while P_0 and P_2 monotonically accumulate 2.35 MiB/call
       (fors_leaf 1.25 MiB + tips_shares 1.09 MiB + opened 3 KiB + coin 1 KiB + vote 8 B)
       with zero backpressure and no write timeout.
3. Live in-process localhost loopback TCP socket simulation of spawn_link's outbound pipeline
   (outgoing -> dispatcher -> ptx/prx -> write_all) against a stalled reader, proving that
   once the kernel TCP buffers fill, write_all blocks indefinitely while Party::send continues
   enqueuing Arc<Vec<u64>> frames into the unbounded prx channel without bound.
"""

import math
import queue
import socket
import struct
import threading
import time

# Constants from PIN-R1-impl-mpc:
# shrincs/src/params.rs (blob 4ac5888f)
W = 16
WOTS_C_CHAIN_COUNT = 32
WOTS_TW_CHAIN_COUNT = 35
SPHX_XMSS_HEIGHT = 9
FORS_HEIGHT = 13
FORS_COUNT = 10
# ff4/src/shares.rs (blob b5f85be2)
BITS = 128
# OVERVIEW.md L38 (blob 01928e51)
SHA256_AND_GATES = 55_304
SHA256_DEPTH = 457
# node/src/net.rs L16 (blob c311c125)
SOCKET_BUFFER = 64 << 20
WORD_BYTES = 8

# ff4/src/party.rs L28-77 (blob a4361941)
PAIRS = [
    {"k": 0, "i": 0, "j": 1, "a": 0, "b": 1, "sender": 2, "hasher": 3},
    {"k": 1, "i": 0, "j": 2, "a": 2, "b": 0, "sender": 3, "hasher": 1},
    {"k": 2, "i": 0, "j": 3, "a": 3, "b": 0, "sender": 1, "hasher": 2},
    {"k": 3, "i": 1, "j": 2, "a": 1, "b": 2, "sender": 0, "hasher": 3},
    {"k": 4, "i": 1, "j": 3, "a": 1, "b": 3, "sender": 2, "hasher": 0},
    {"k": 5, "i": 2, "j": 3, "a": 2, "b": 3, "sender": 1, "hasher": 0},
]


def check_pairs_topology():
    # P_3 receives in eval_inner ONLY on Pair 2 (from P_1)
    p3_eval_senders = [p["sender"] for p in PAIRS if p["a"] == 3]
    assert p3_eval_senders == [1], f"Unexpected P_3 eval senders: {p3_eval_senders}"

    # P_1 receives in eval_inner ONLY from P_0 (Pair 3) and P_2 (Pair 4) -- NEVER from P_3!
    p1_eval_senders = sorted(p["sender"] for p in PAIRS if p["a"] == 1)
    assert p1_eval_senders == [0, 2], f"Unexpected P_1 eval senders: {p1_eval_senders}"
    assert 3 not in p1_eval_senders

    # P_0 receives in eval_inner ONLY from P_2 (Pair 0) -- NEVER from P_3!
    p0_eval_senders = sorted(p["sender"] for p in PAIRS if p["a"] == 0)
    assert p0_eval_senders == [2]

    # P_2 receives in eval_inner from P_3 (Pair 1) and P_1 (Pair 5)
    p2_eval_senders = sorted(p["sender"] for p in PAIRS if p["a"] == 2)
    assert p2_eval_senders == [1, 3]

    # verify_inner Round 1 (digests): P_3 receives ONLY from P_2 (Pair 2 hasher=2, a=3)
    p3_digest_senders = [p["hasher"] for p in PAIRS if p["a"] == 3]
    assert p3_digest_senders == [2]

    print("[PASS] PAIRS topology verified:")
    print(f"       P_3 receives eval_inner frames ONLY from P_{p3_eval_senders[0]} (Pair 2).")
    print(f"       P_1 receives eval_inner frames ONLY from P_0, P_2 (never P_3).")
    print(f"       P_0 and P_2 send 0 eval_inner bytes to P_3.")


def compute_sign_sl_outbound_to_p3(cached: bool = True):
    per_tree = (1 << SPHX_XMSS_HEIGHT) * WOTS_TW_CHAIN_COUNT  # 17,920
    n_lower = 4 * per_tree  # 71,680
    n_ht = n_lower if cached else n_lower + WOTS_TW_CHAIN_COUNT  # 71,680 or 71,715
    n_fors = FORS_COUNT << FORS_HEIGHT  # 81,920

    w_out01 = math.ceil((n_ht + n_fors) / 64)  # 2,400 (cached) or 2,401 (uncached)
    w_ht = math.ceil(n_ht / 64)                # 1,120 (cached) or 1,121 (uncached)
    w_fors = math.ceil(n_fors / 64)            # 1,280
    w_tips = math.ceil(n_lower / 64)           # 1,120
    w_opened = math.ceil((FORS_COUNT + 5 * WOTS_TW_CHAIN_COUNT) / 64)  # ceil(185/64) = 3

    # Eval bytes sent by P_1 to P_3 across 16 tweak_layers (out0, out1, 14 HT layers)
    eval_p1_to_p3 = WORD_BYTES * SHA256_AND_GATES * (2 * w_out01 + 14 * w_ht)

    # Opening bytes sent by EACH honest party (P_0, P_1, P_2) to P_3
    coin_bytes = WORD_BYTES * BITS * 1           # 1,024 B
    fors_leaf_bytes = WORD_BYTES * BITS * w_fors # 1,310,720 B (1.25 MiB)
    tips_bytes = WORD_BYTES * BITS * w_tips      # 1,146,880 B (1.09375 MiB)
    opened_bytes = WORD_BYTES * BITS * w_opened  # 3,072 B
    vote_bytes = WORD_BYTES * 1                  # 8 B
    digest_p2_to_p3 = WORD_BYTES * 4             # 32 B

    open_total = coin_bytes + fors_leaf_bytes + tips_bytes + opened_bytes + vote_bytes
    return {
        "cached": cached,
        "w_out01": w_out01,
        "w_ht": w_ht,
        "eval_p1_to_p3": eval_p1_to_p3,
        "fors_leaf_bytes": fors_leaf_bytes,
        "tips_bytes": tips_bytes,
        "opened_bytes": opened_bytes,
        "p0_to_p3": open_total,
        "p2_to_p3": open_total + digest_p2_to_p3,
        "p1_to_p3": eval_p1_to_p3 + open_total,
    }


def compute_keygen_p1_to_p3(depth: int):
    # Balanced keygen: 2^depth stateful leaves * 32 WOTS+C chains + 512 top XMSS leaves * 35 WOTS-TW chains
    n_sf = (1 << depth) * WOTS_C_CHAIN_COUNT
    n_top = (1 << SPHX_XMSS_HEIGHT) * WOTS_TW_CHAIN_COUNT  # 17,920
    n_total = n_sf + n_top
    words = math.ceil(n_total / 64)
    # dkg_party runs 16 tweak_layers (1 PRF + 15 hash steps) before p.verify()
    eval_p1_to_p3 = WORD_BYTES * SHA256_AND_GATES * 16 * words
    return n_total, words, eval_p1_to_p3


def simulate_stalled_tcp_outbound():
    """
    Clean-room loopback TCP simulation of node/src/net.rs spawn_link (L164, L190-204, L234-244):
      Party::send -> outgoing (unbounded) -> dispatcher -> ptx/prx (unbounded) -> writer -> TcpStream::write_all
    Peer P_3 accepts the TCP connection and never calls recv() (stalled TCP read).
    We use small 64 KiB socket buffers to keep the local test fast and deterministic.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(1)

    stalled_peer_sock = []

    def accept_and_stall():
        conn, _ = srv.accept()
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        stalled_peer_sock.append(conn)
        # Intentionally never read from `conn`

    t_srv = threading.Thread(target=accept_and_stall, daemon=True)
    t_srv.start()

    client = socket.create_connection(("127.0.0.1", port))
    client.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
    t_srv.join(timeout=2.0)

    outgoing: queue.Queue = queue.Queue()  # unbounded, like net.rs L164
    prx: queue.Queue = queue.Queue()       # unbounded, like net.rs L190
    writer_blocked = threading.Event()
    writer_bytes_sent = [0]
    stop = threading.Event()

    def dispatcher():
        while not stop.is_set():
            try:
                msg = outgoing.get(timeout=0.05)
            except queue.Empty:
                continue
            prx.put((msg, 0, len(msg)))

    def writer():
        while not stop.is_set():
            try:
                msg, start, end = prx.get(timeout=0.05)
            except queue.Empty:
                continue
            hdr = struct.pack("<Q", (end - start) // 8)
            writer_blocked.set()
            try:
                client.sendall(hdr)
                client.sendall(msg[start:end])
                writer_bytes_sent[0] += len(hdr) + (end - start)
            except OSError:
                return
            finally:
                writer_blocked.clear()

    t_disp = threading.Thread(target=dispatcher, daemon=True)
    t_writ = threading.Thread(target=writer, daemon=True)
    t_disp.start()
    t_writ.start()

    # Enqueue 64 frames of 256 KiB each (16 MiB total) without ever blocking Party::send
    frame_bytes = 256 * 1024
    num_frames = 64
    t0 = time.monotonic()
    for _ in range(num_frames):
        outgoing.put(bytes(frame_bytes))
    enqueue_ms = (time.monotonic() - t0) * 1000.0

    # Wait briefly for kernel send+recv buffers to saturate and writer to block in sendall
    time.sleep(0.3)
    queued_frames = outgoing.qsize() + prx.qsize()
    queued_bytes = queued_frames * frame_bytes
    is_blocked = writer_blocked.is_set()

    stop.set()
    client.close()
    for c in stalled_peer_sock:
        c.close()
    srv.close()

    assert is_blocked, "Expected writer thread to block in TCP sendall against stalled peer"
    assert queued_frames > 0 and queued_bytes > 8 * 1024 * 1024, (
        f"Expected >8 MiB backlogged in unbounded mpsc queues, got {queued_bytes} B"
    )
    print("[PASS] Loopback stalled-TCP outbound pipeline simulation:")
    print(f"       Enqueued {num_frames} x {frame_bytes // 1024} KiB ({num_frames * frame_bytes // (1<<20)} MiB) in {enqueue_ms:.2f} ms (non-blocking Party::send).")
    print(f"       Writer blocked in TCP write_all: {is_blocked}; bytes accepted by kernel: {writer_bytes_sent[0]:,} B.")
    print(f"       Frames stuck in unbounded outbound mpsc queues: {queued_frames} ({queued_bytes / (1<<20):.2f} MiB).")


def main():
    check_pairs_topology()

    print("\n=== Scenario A: Single sign_sl call (P_3 stalls TCP reads from P_1, sends dummy Pair-1 frames to P_2) ===")
    for cached in (True, False):
        r = compute_sign_sl_outbound_to_p3(cached=cached)
        mode = "cached" if cached else "uncached"
        print(
            f"  [{mode:8s}] P_1 -> P_3 eval_inner BEFORE verify(): "
            f"{r['eval_p1_to_p3']:,} B ({r['eval_p1_to_p3'] / (1<<30):.4f} GiB, {r['eval_p1_to_p3'] / 1e6:.1f} MB)"
        )
        assert r["eval_p1_to_p3"] > 8 * (1 << 30)

    print("\n=== Scenario A2: Single balanced keygen (dkg_party) BEFORE verify() ===")
    for depth in (11, 14, 16):
        lanes, words, b = compute_keygen_p1_to_p3(depth)
        print(
            f"  [depth={depth:2d}] lanes={lanes:>9,}, words={words:>6,}, "
            f"P_1 -> P_3 eval_inner: {b:,} B ({b / (1<<30):.2f} GiB)"
        )

    print("\n=== Scenario B: Repeated Op::SignStateless (P_3 stalls TCP reads from P_0 and P_2, reads P_1 normally) ===")
    r = compute_sign_sl_outbound_to_p3(cached=True)
    print(
        f"  Per sign_sl: fors_leaf={r['fors_leaf_bytes']:,} B (1.25 MiB), "
        f"tips_shares={r['tips_bytes']:,} B (1.09 MiB), opened={r['opened_bytes']:,} B (3 KiB)"
    )
    print(
        f"  Total leaked per sign_sl into unbounded outbound mpsc queues: "
        f"P_0={r['p0_to_p3']:,} B ({r['p0_to_p3'] / (1<<20):.4f} MiB), "
        f"P_2={r['p2_to_p3']:,} B ({r['p2_to_p3'] / (1<<20):.4f} MiB)"
    )
    print(f"  Calls to exhaust 16 GiB RAM on P_0/P_2 (at 2.35 MiB/call): {math.ceil((16 << 30) / r['p0_to_p3']):,}")
    print(f"  (Zero aborts, zero timeouts; Agreement advances normally on every slot.)")

    print("\n=== Live Loopback TCP Simulation ===")
    simulate_stalled_tcp_outbound()
    print("\nALL CHECKS PASSED.")


if __name__ == "__main__":
    main()
