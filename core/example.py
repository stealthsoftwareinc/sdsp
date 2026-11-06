import json

import sdsp


def main():
  sk, pk = sdsp.generate_key()
  print("Example secret key:")
  print(json.dumps(sk, indent=2))
  print()
  print("Example public key:")
  print(json.dumps(pk, indent=2))
  print()
  print("The bindings work!")


if __name__ == "__main__":
  main()
