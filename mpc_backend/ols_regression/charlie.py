import socket
import struct
import subprocess
import os

def start_charlie(port=5000):
    host = '0.0.0.0'
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((host, port))
    server_socket.listen(2)
    
    print(f"Charlie is running. Waiting for Alice and Bob on port {port}...")

    parties = {} # Stores {party_id: (tokens, connection)}

    while len(parties) < 2:
        conn, addr = server_socket.accept()
        # Data format: PartyID(int), Token1(uint64), Token2(uint64)
        data = conn.recv(1024).decode().split(',')
        p_id, t1, t2 = data[0], data[1], data[2]
        
        print(f"Received request from Party {p_id} with tokens ({t1}, {t2})")
        parties[p_id] = {"tokens": (t1, t2), "conn": conn}

    # Verify tokens match
    p1_id, p2_id = list(parties.keys())
    if parties[p1_id]["tokens"] == parties[p2_id]["tokens"]:
        m, n = parties[p1_id]["tokens"]
        print(f"Tokens match! Generating triples for {m}x{n}...")
        
        # Run the executable
        cmd = ["./bin/dealer_triples", "--x-rows", m, "--x-cols", n, 
               "--out0", "triples_party0.bin", "--out1", "triples_party1.bin"]
        subprocess.run(cmd, check=True)

        # Send files back
        for p_id, info in parties.items():
            filename = "triples_party0.bin" if p_id == "1" else "triples_party1.bin" # Mapping to your PID
            with open(filename, "rb") as f:
                info["conn"].sendall(f.read())
            print(f"Sent {filename} to Party {p_id}")
            info["conn"].close()
    else:
        print("CRITICAL ERROR: Token mismatch between Alice and Bob!")
        for info in parties.values():
            info["conn"].sendall(b"ERROR: Mismatch")
            info["conn"].close()

if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 5000
    start_charlie(port)