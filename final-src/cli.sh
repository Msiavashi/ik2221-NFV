#!/bin/bash

# VM Run Script for IK2221 Phase 1

run_vm() {
    echo "Starting QEMU VM..."
    qemu-system-x86_64 \
        -smp 6 -m 12G \
        -drive file=ik2221.qcow2,format=qcow2 \
        -netdev user,id=net0,hostfwd=tcp::2222-:22 \
        -device e1000,netdev=net0 \
        -vga virtio \
        -display default \
        -usb -device usb-tablet
}

# Check if QEMU is installed
if ! command -v qemu-system-x86_64 &> /dev/null; then
    echo "Error: qemu-system-x86_64 is not installed"
    exit 1
fi

# Check if the disk image exists
if [ ! -f "ik2221.qcow2" ]; then
    echo "Error: ik2221.qcow2 file not found"
    exit 1
fi

# Run the VM
run_vm