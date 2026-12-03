CXX = g++
CXXFLAGS = -Wall -std=c++17
LDFLAGS = -lcryptopp

TARGET = cipher_prog
SRC = main.cpp

all: $(TARGET)

$(TARGET): $(SRC)
	$(CXX) $(CXXFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET) *.o
