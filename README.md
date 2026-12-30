# LLMNR Responder

Answers LLMNR queries for "phone" with the IP address of the
interface that received the query.

## Usage

Runs as a Magisk service module. service.sh waits for rndis0 to appear,
then starts ./llmnr. The binary listens on UDP 5355 (0.0.0.0).

Query from a PC on the same RNDIS link:
    ping phone

## How it works

A single UDP socket is bound to 0.0.0.0:5355. The IP_PKTINFO socket
option is enabled so that recvmsg() reports which interface received
each query. The response is sent via sendmsg() with IP_PKTINFO, using
the receiving interface's IP as the source address. This eliminates the
previous problem where two sockets on the same port caused the kernel
to deliver RNDIS queries to the wlan0 socket.

## Compile

The original binary was compiled with the Android NDK (bionic libc).
This version was compiled with aarch64-linux-gnu-gcc (statically linked)
because the Android NDK was not available:

    aarch64-linux-gnu-gcc -O2 -static -o llmnr llmnr.c

## Patches applied

1. get_ip() used `grep -oP` which Android grep does not support.
   Patched to use `awk` and `cut`.
2. Replaced two-socket design (rndis0 + wlan0) with a single socket
   bound to 0.0.0.0. Uses IP_PKTINFO and recvmsg()/sendmsg() to
   dynamically determine the receiving interface and respond with
   the correct IP address.

## Files

    llmnr           compiled binary (refactored, statically linked)
    llmnr.c         source
    llmnr_orig      original unpatched binary
    service.sh      Magisk service script
    module.prop     Magisk module metadata

## Credits

This module was created with the assistance of an LLM (large language model).
The refactoring from a two-socket design to a single socket with IP_PKTINFO
followed the guide and architecture described in the module documentation.
The LLM generated the refactored source, compiled it, and verified the
behaviour. Human review and testing confirmed correctness.

## License

GPL-3.0-or-later
