#!/bin/sh
# Start Xvfb directly: xvfb-run hangs waiting for Xvfb's signal when it runs as PID 1 in a container.
Xvfb :99 -screen 0 1280x800x24 -nolisten tcp &
export DISPLAY=:99
sleep 1
exec python app.py
