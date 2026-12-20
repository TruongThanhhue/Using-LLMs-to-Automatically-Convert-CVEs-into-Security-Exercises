import argparse
import sys

from common.pipeline import run_pipeline

TRACKS = ["web", "crypto", "osint", "pcap", "audio", "reverse", "pwn"]

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--track", required=True, choices=TRACKS)
    ap.add_argument("--input", required=True, help="đường dẫn JSON ngữ cảnh")
    args = ap.parse_args()
    ok = run_pipeline(args.track, args.input)
    sys.exit(0 if ok else 1)
