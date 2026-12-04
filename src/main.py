import argparse
import sys

from rich.console import Console

from run import Run
from nsm_vars import Variables

# Raise the open-file limit so a high -t does not hit "too many open files"
try:
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
except Exception:
    pass

console = Console()

WORDLIST_MAP = {
    "1": "tiny.txt",
    "2": "small.txt",
    "3": "medium.txt",
    "4": "large.txt",
}

DEFAULT_STATUS_CODES = [200, 204, 301, 302, 303, 304]


def parse_args():
    parser = argparse.ArgumentParser(
        description="Deep infrastructure scanning and enumeration framework"
    )

    # Input options
    parser.add_argument("-i", help="Input file containing list of IPs")
    parser.add_argument("-u", help="Single URL target for scanning")
    parser.add_argument("-d", help="Input file containing list of domains")
    parser.add_argument("-t", type=int, default=1000, help="Maximum threads (default: 1000)")

    # Scan types
    parser.add_argument("--rdns", action="store_true", help="Perform reverse DNS lookup on IPs")
    parser.add_argument("--ports", action="store_true", help="Perform port scanning on IPs")
    parser.add_argument("--subs", action="store_true", help="Perform subdomain enumeration")
    parser.add_argument(
        "--live",
        action="store_true",
        help="Check which subs/domains are alive and split out priority (keyword) hits",
    )
    parser.add_argument("--dirs", action="store_true", help="Perform directory/file bruteforce")
    parser.add_argument("--all", action="store_true", help="Run all available scan types")

    # Scan config
    parser.add_argument(
        "--status-codes",
        help="Comma-separated HTTP status codes to filter (default: 200,204,301,302,303,304)",
    )
    parser.add_argument(
        "--sub-wordlist",
        default="2",
        help="Subdomain wordlist: 1=tiny, 2=small, 3=medium, 4=large, "
        "or a custom filename in database/subdomains/ (default: 2)",
    )
    parser.add_argument(
        "--dir-wordlist",
        default="2",
        help="Directory wordlist: 1=tiny, 2=small, 3=medium, 4=large, "
        "or a custom filename in database/directories/ (default: 2)",
    )
    parser.add_argument("--mutations", help="Custom mutations wordlist for subdomain permutations")

    # Output
    parser.add_argument("--timeout", type=int, default=5, help="Request timeout in seconds (default: 5)")
    parser.add_argument(
        "--delay",
        type=float,
        default=0,
        help="Seconds to sleep between requests per thread (default: 0)",
    )
    parser.add_argument("--save", action="store_true", help="Save scan results to file")
    parser.add_argument(
        "--autosave",
        type=int,
        help="Seconds between incremental autosaves of results to disk while scanning "
        "(0 = off, default: 30 with --all, otherwise off)",
    )
    parser.add_argument(
        "--save-path",
        help="Custom folder for results inside database/saved_scans/",
    )
    parser.add_argument("--x", help="Custom output filename")

    if len(sys.argv) == 1:
        parser.print_help()
        sys.exit()

    return parser.parse_args()


def resolve_status_codes(raw):
    if not raw:
        return DEFAULT_STATUS_CODES
    return [int(code.strip()) for code in raw.split(",")]


def resolve_autosave(args):
    if args.autosave is not None:
        return args.autosave
    return 30 if args.all else 0


def main():
    args = parse_args()

    Variables.ips = args.i
    Variables.url = args.u
    Variables.domains = args.d
    Variables.max_threads = args.t

    if args.all:
        Variables.scan_rdns = True
        Variables.scan_ports = True
        Variables.scan_sub = True
        Variables.scan_live = True
        Variables.scan_dir = True
    else:
        Variables.scan_rdns = args.rdns
        Variables.scan_ports = args.ports
        Variables.scan_sub = args.subs
        Variables.scan_live = args.live
        Variables.scan_dir = args.dirs

    Variables.status_codes = resolve_status_codes(args.status_codes)
    Variables.wordlist_sub = args.sub_wordlist
    Variables.wordlist_dir = args.dir_wordlist
    # A value outside the map is a custom wordlist filename
    Variables.s_name = WORDLIST_MAP.get(args.sub_wordlist, args.sub_wordlist)
    Variables.d_name = WORDLIST_MAP.get(args.dir_wordlist, args.dir_wordlist)
    Variables.mutations = args.mutations
    Variables.timeout = args.timeout
    Variables.delay = args.delay
    Variables.autosave = resolve_autosave(args)
    Variables.save = args.save
    Variables.save_name = args.x
    Variables.save_path = args.save_path

    c1 = "bold green"
    c4 = "bold blue"

    console.print(
        f"\n[{c1}]=========   CONSTANTS   =========\n",
        f"[{c1}][+] Url:[{c4}] {args.u}"
        f"\n[{c1}] [+] Domains:[{c4}] {args.d}"
        f"\n[{c1}] [+] Max_Threads:[{c4}] {args.t}"
        f"\n[{c1}] [+] Sub-Wordlist:[{c4}] {Variables.s_name}"
        f"\n[{c1}] [+] Dir-Wordlist:[{c4}] {Variables.d_name}"
        f"\n[{c1}] [+] Mutations:[{c4}] {args.mutations}"
        f"\n[{c1}] [+] Status_Codes:[{c4}] {Variables.status_codes}"
        f"\n[{c1}] [+] Timeout:[{c4}] {args.timeout}"
        f"\n[{c1}] [+] File_Saving:[{c4}] {args.save}",
        f"\n[{c1}]=================================",
    )

    Run.runner()


main()
