#!/bin/bash

if [ -z "${driverName:-}" ]; then
  export driverName=postgres
fi

exec /server
