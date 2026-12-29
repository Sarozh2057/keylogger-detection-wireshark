import socket

HOST = "127.0.0.1"
PORT = 8080

server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

server.bind((HOST, PORT))

server.listen(5)

print("Receiver is running...")
print("Waiting for incoming connections...")

while True:
    connection, address = server.accept()

    print(f"Connected to: {address}")

    while True:
        data = connection.recv(1024)

        if not data:
            break

        print(f"Received: {data.decode('utf-8', errors='replace')}")

    connection.close()