import struct
import os
import sys

def read_64bit_binary(filename):
    """
    Reads a binary file in 8-byte chunks and converts each chunk
    into an unsigned 64-bit integer (uint64_t).
    """
    if not os.path.exists(filename):
        print(f"Error: File '{filename}' not found.")
        return

    # 'Q' represents an unsigned 64-bit integer (unsigned long long in C++)
    # '<Q' ensures Little Endian (standard for Intel/AMD/ARM)
    # Use '>Q' if your data source is Big Endian
    fmt = '<Q'
    chunk_size = struct.calcsize(fmt) # This will be 8

    print(f"{'Offset':<10} | {'Hex Value':<20} | {'Unsigned 64-bit Integer'}")
    print("-" * 60)

    try:
        with open(filename, 'rb') as f:
            offset = 0
            while True:
                # Read exactly 8 bytes
                chunk = f.read(chunk_size)
                
                # If chunk is empty, we've reached End Of File
                if not chunk:
                    break
                
                # If we have a partial chunk (less than 8 bytes), handle it
                if len(chunk) < chunk_size:
                    print(f"Warning: Trailing data detected ({len(chunk)} bytes). Not a full 64-bit block.")
                    break

                # Unpack the binary data
                # unpack returns a tuple, so we take the first element [0]
                value = struct.unpack(fmt, chunk)[0]
                
                # Print the results nicely
                print(f"{offset:<10} | {chunk.hex(' '):<20} | {value}")
                
                offset += chunk_size

    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    # Default file name or take from command line argument
    target_file = sys.argv[1] if len(sys.argv) > 1 else "alice_y.bin"
    read_64bit_binary(target_file)