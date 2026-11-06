import subprocess
import sys
import argparse
import socket

# Define the sequence of jobs
jobs = ["step_one","step_two_preprocess","step_two","step_three"]

# Get triples from Charlie
def get_triples_from_charlie(charlie_ip, charlie_port, pid, t1, t2):
    print(f"Connecting to Charlie at {charlie_ip}...")
    try: 
      with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
          s.connect((charlie_ip, charlie_port))
          # Send ID and tokens
          message = f"{pid},{t1},{t2}"
          s.sendall(message.encode())
          
          # Receive the binary file
          with open(f"triples_party{int(pid)-1}.bin", "wb") as f:
              while True:
                  data = s.recv(4096)
                  if not data: break
                  f.write(data)
      print("Triples received from Charlie.")
    except Exception as e:
      print(f"NETWORK ERROR: Could not reach Charlie: {e}")
      sys.exit(1) # Stop the pipeline here

def generate_triple_files(x_rows, x_cols):
    command = ["./bin/dealer_triples",
               "--x-rows", str(x_rows),
               "--x-cols", str(x_cols),
               "--out0", "triples_party0.bin",
               "--out1", "triples_party1.bin"]
    print(f"Running command: {' '.join(command)}")
    try:
        result = subprocess.run(command, check=False)
    except FileNotFoundError:
        print("ERROR: The executable './bin/dealer_triples' was not found.")
        sys.exit(1)

    if result.returncode != 0:
        print(f"CRITICAL ERROR: dealer_triples failed with code {result.returncode}")
        sys.exit(1)

    print("Wrote triples_party0.bin and triples_party1.bin.")

def run_local_pipeline():
    # 1. Setup the Argument Parser
    parser = argparse.ArgumentParser(description="ols_regression")
    
    # Define your tokens here
    parser.add_argument("--pid", default=None, help="Party identifier (1 or 2)")
    parser.add_argument("--port", default=None, help="Port")
    parser.add_argument("--mode", choices=["tied", "split-preprocess", "split-online"],
                        default="tied",
                        help="tied (default): Charlie online with Alice/Bob; run every "
                             "stage in one invocation. "
                             "split-preprocess: Charlie locally writes triple files, then exit. "
                             "split-online: run step_one/two/three later using the saved "
                             "triples, with no contact to Charlie.")
    parser.add_argument("--input1-share", default=None,
                        help="This party's XOR share of logical input 1 "
                             "(required unless --mode split-preprocess)")
    parser.add_argument("--input2-share", default=None,
                        help="This party's XOR share of logical input 2 "
                             "(required unless --mode split-preprocess)")
    parser.add_argument("--input1-rows", type=int, required=True,
                        help="Rows in logical input 1")
    parser.add_argument("--input2-rows", type=int, required=True,
                        help="Rows in logical input 2")
    parser.add_argument("--input1-cols", type=int, required=True,
                        help="Columns in logical input 1, including id")
    parser.add_argument("--input2-cols", type=int, required=True,
                        help="Columns in logical input 2, including id")
    parser.add_argument("--y-column-index", type=int, default=5,
                        help="0-based joined-payload column to extract as y")
    parser.add_argument("--x-rows", type=int, default=None,
                        help="Override post-join X rows (default: "
                             "input1-rows + input2-rows, the emit-N join output)")
    parser.add_argument("--x-cols", type=int, default=None,
                        help="Override post-join X cols (default: "
                             "(input1-cols-1) + (input2-cols-1) - 1, the joined payload "
                             "minus the y column)")
    parser.add_argument("--name", default=None, help="alice or bob")
    parser.add_argument("--charlie-ip", default=None,
                        help="Charlie's Server IP (required for tied mode only)")
    parser.add_argument("--charlie-port", type=int, default=None,
                        help="Charlie's Port (required for tied mode only)")
    parser.add_argument("--alice-ip", default="127.0.0.1",
                        help="Alice's IP, used by Bob to connect for step_one, step_two, step_three. "
                             "Defaults to 127.0.0.1 for the single-host demo.")
    parser.add_argument("--tls-cert", default="",
                        help="Optional TLS certificate PEM path for step_one and step_three")
    parser.add_argument("--tls-key", default="",
                        help="Optional TLS private key PEM path for step_one and step_three")
    parser.add_argument("--tls-ca", default="",
                        help="Optional TLS CA PEM path for step_one and step_three")
    #parser.add_argument("--sid",  required=True, help="Session identifier") # for later use

    # Parse the arguments from the command line
    args = parser.parse_args()

    # string tokens
    pid = args.pid
    port = args.port
    name = args.name
    #sid = args.sid # for later us
    # x-rows / x-cols are public and fully determined by the input dimensions, so
    # derive them instead of trusting a hand-entered value that can drift out of
    # sync with step_one. The join emits N = input1-rows + input2-rows padded
    # rows; the joined payload is (input1-cols-1) + (input2-cols-1) values, one of
    # which becomes y. Pass --x-rows/--x-cols only to size a larger upper-bound triple.
    x_rows = args.x_rows if args.x_rows is not None else args.input1_rows + args.input2_rows
    x_cols = args.x_cols if args.x_cols is not None else (args.input1_cols - 1) + (args.input2_cols - 1) - 1
    token1 = str(x_rows)
    token2 = str(x_cols)
    tls_args = []
    if args.tls_cert or args.tls_key or args.tls_ca:
        if not (args.tls_cert and args.tls_key and args.tls_ca):
            print("ERROR: --tls-cert, --tls-key, and --tls-ca must be provided together")
            sys.exit(1)
        tls_args = [args.tls_cert, args.tls_key, args.tls_ca]

    # Select which stages to run for this mode. The preprocessing stage has two
    # mode-specific implementations. In tied mode, Alice/Bob fetch triples from
    # Charlie over the live demo socket. In split-preprocess, Charlie runs
    # locally and writes both files for later S3 or other out-of-band distribution.
    active_jobs = {
        "tied": jobs,
        "split-preprocess": ["step_two_preprocess"],
        "split-online": ["step_one", "step_two", "step_three"],
    }[args.mode]

    if args.mode in ("tied", "split-online") and (
            args.pid is None or args.port is None or args.name is None):
        print(f"ERROR: --pid, --port, and --name are required for --mode {args.mode}")
        sys.exit(1)

    if args.mode == "tied" and (
            args.charlie_ip is None or args.charlie_port is None):
        print(f"ERROR: --charlie-ip and --charlie-port are required for --mode {args.mode}")
        sys.exit(1)

    if "step_one" in active_jobs and (
            args.input1_share is None or args.input2_share is None):
        print(f"ERROR: --input1-share and --input2-share are required for --mode {args.mode}")
        sys.exit(1)

    print(f"--- Running in '{args.mode}' mode ---")
    for job in active_jobs:
        print(f"--- Executing {job} ---")

        if job == "step_one":
            command = [f"./bin/{job}",
                       pid,
                       port,
                       args.input1_share,
                       args.input2_share,
                       name,
                       str(args.y_column_index),
                       str(args.input1_rows),
                       str(args.input2_rows),
                       str(args.input1_cols),
                       str(args.input2_cols),
                       args.alice_ip]
            command.extend(tls_args)
        elif job == "step_two_preprocess":
            if args.mode == "split-preprocess":
                generate_triple_files(x_rows, x_cols)
            else:
                get_triples_from_charlie(args.charlie_ip, args.charlie_port, pid, token1, token2)
            continue # skip the rest
        elif job == "step_two":
            if name == "alice":
                command = [f"./bin/party_compute",
                           "--party", "0",
                           "--port", port,
                           "--x-share", "alice_X.bin",
                           "--y-share", "alice_y.bin",
                           "--triples", "triples_party0.bin",
                           "--out", "party0.bin",
                           "--verbose"]
            else:
                command = [f"./bin/party_compute",
                           "--party", "1",
                           "--host", args.alice_ip,
                           "--port", port,
                           "--x-share", "bob_X.bin",
                           "--y-share", "bob_y.bin",
                           "--triples", "triples_party1.bin",
                           "--out", "party1.bin",
                           "--verbose"]
        elif job == "step_three":
            # step_three also reads step_one's y shares (same `_y.bin` step_two
            # consumed) to compute yᵀy, and step_one's `_count.bin` (a share of
            # the matched-row count m) for the SE degrees of freedom (df = m − p).
            if name == "alice":
                command = [f"./bin/{job}", pid, port,
                           "party0.bin", "alice_y.bin", "alice_count.bin", args.alice_ip]
            else:
                command = [f"./bin/{job}", pid, port,
                           "party1.bin", "bob_y.bin", "bob_count.bin", args.alice_ip]
            command.extend(tls_args)
        else:
            print(f"ERROR: No job found matching the job {job}")
        
        # Print out the command     
        print(f"Running command: {' '.join(command)}")
        
        try:
            # shell=False (default) is best; it uses the list we created above.
            result = subprocess.run(command, check=False)
            
            if result.returncode != 0:
                print(f"CRITICAL ERROR: {job} failed with code {result.returncode}")
                sys.exit(1)

            if job == "step_one":
                print(f"[{name.upper()}] Using X dimensions: {token1}x{token2}")
                
        except FileNotFoundError:
            print(f"ERROR: The executable './bin/{job}' was not found.")
            sys.exit(1)
            
    print("ols_regression finished successfully.")

if __name__ == "__main__":
    run_local_pipeline()

