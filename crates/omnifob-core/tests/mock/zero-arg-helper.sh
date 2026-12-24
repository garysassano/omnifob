#!/bin/sh
# A credential helper without arguments, for `command.rs`.
echo run >>"${0%/*}/runs"
printf '{"env":{"TOKEN":"zero-arg-ok"},"expires_at":"2100-01-01T00:00:00Z"}'
