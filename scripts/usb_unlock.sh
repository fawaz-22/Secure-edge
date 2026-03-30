#!/bin/bash

PASSWORD="edge123"

read -s -p "Enter USB unlock password: " INPUT
echo

if [ "$INPUT" != "$PASSWORD" ]; then
    echo "Wrong password"
    exit 1
fi

echo "Connected USB devices:"
sudo usbguard list-devices

echo
read -p "Enter device ID to allow: " DEVICE_ID

sudo usbguard allow-device $DEVICE_ID

echo "Device $DEVICE_ID unlocked"
