import argparse

def build_parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", help="")
    parser.add_argument("-p", "--ports", default=None, 
                        help="the ports to scan (default: top 1000 most popular ports)")
    parser.add_argument("-t", "--threads", default=50, type=int,
                        help="the amount of concurrent threads used (default: 50)")
    parser.add_argument("-m", "--mode", default=None,
                        help="scanning technique to use: syn, tcp, udp (default: syn)")
    parser.add_argument("-v", "--verbose", action="count", default=0,
                        help="level of verbosity (-v, -vv, -vvv)")
    parser.add_argument("-Np", "--no-ping", action="store_false", default=True,
                        help="disable icmp host discovery")

    return parser


def parse_args(argv=None):
    return build_parser().parse_args(argv)
