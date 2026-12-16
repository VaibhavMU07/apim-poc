#!/bin/bash
set -e
gunicorn --bind "0.0.0.0:${PORT:-8000}" --workers 2 --timeout 120 server:app
