#!/bin/sh
docker rm -f badtests 2>/dev/null
docker rmi -f badtests 2>/dev/null
docker build -t badtests .
docker run -d --name badtests --restart unless-stopped --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp --memory 256m --pids-limit 64 --user 10001:10001 -p 127.0.0.1:60666:60666 badtests
