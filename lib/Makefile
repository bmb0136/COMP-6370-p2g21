CC = gcc
CFLAGS = -Wall -Werror -ggdb -fPIC

SRC = sniffer.c
TARGET = sniffer.so

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -shared -o $(TARGET) $(SRC) -lpcap
