import socket
import time

HOST = "127.0.0.1"
PORT = 8080

print("Starting simulated network activity...")

for i in range(1, 21):
    message = f"SIMULATED_TEST_DATA_{i}"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
        client.connect((HOST, PORT))
        client.sendall(message.encode("utf-8"))

    print(f"Sent packet {i}: {message}")

    time.sleep(3)

print("Simulation completed!")