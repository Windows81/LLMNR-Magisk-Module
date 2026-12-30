# LLMNR Magisk Module

A Magisk module that answers LLMNR queries for "phone" with the IP address of the interface that received the query.

## Usage

Runs as a Magisk service module. service.sh waits for rndis0 to appear, then starts `./llmnr`, a binary compiled from `./llmnr.c`. The binary listens on UDP 5355 (`0.0.0.0`).

Query from a PC on the same RNDIS link:
```
ping phone
```

## How it works

A single UDP socket is bound to `0.0.0.0:5355`. The `IP_PKTINFO` socket option is enabled so that `recvmsg()` reports which interface received each query. The response is sent via `sendmsg()` with `IP_PKTINFO`, using the receiving interface's IP as the source address. This eliminates the previous problem where two sockets on the same port caused the kernel to deliver RNDIS queries to the wlan0 socket.

## Compile

The binary can be compiled with aarch64-linux-gnu-gcc (statically linked) or the Android NDK (bionic libc):

```
aarch64-linux-gnu-gcc -O2 -static -o llmnr llmnr.c
```

## Credits

This module was created with the assistance of Beam from Reflection AI, a large language model.

VisualPlugin (the repo's owner) does not fully understand this code as of 2026-12-29. However, human review and testing confirmed correctness.

## License

GPL-3.0-or-later
