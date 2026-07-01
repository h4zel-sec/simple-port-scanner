This is a simple port scanning tool written in Python to demonstrate network reconnaissance techniques.

##### How it works
This tool scans port by sending raw packets with SYN flag in a technique known as SYN scan or half-open scan to all ports simutaeneously to the target and have a universal listener waiting to catch all the responses. This approach significantly reduces time by not waiting for individual response. It also has threading capabilities, which also speeds up the process.
e
