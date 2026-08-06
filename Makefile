CXX := g++
TARGET := send-arp

CPPFLAGS := -IHeaders
CXXFLAGS := -std=c++17 -Wall -Wextra -O2
LDLIBS := -lpcap

SOURCES := $(wildcard Sources/*.cpp)
OBJECTS := $(SOURCES:.cpp=.o)
DEPS := $(OBJECTS:.o=.d)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CXX) $(OBJECTS) -o $@ $(LDLIBS)

Sources/%.o: Sources/%.cpp
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

-include $(DEPS)

clean:
	$(RM) $(TARGET) $(OBJECTS) $(DEPS)
