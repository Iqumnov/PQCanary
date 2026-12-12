JAVAC ?= javac
JAR ?= jar
TARGET := pqcanary-agent.jar

.PHONY: all clean

all: $(TARGET)

PqCanaryAgent.class: PqCanaryAgent.java
	$(JAVAC) -Xlint:all -Werror $<

$(TARGET): PqCanaryAgent.class MANIFEST.MF
	$(JAR) cfm $@ MANIFEST.MF PqCanaryAgent*.class

clean:
	rm -f PqCanaryAgent*.class $(TARGET)

