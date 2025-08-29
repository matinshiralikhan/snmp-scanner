package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"strings"
)

// Logger provides leveled logging functionality.
type Logger struct {
	InfoLogger  *log.Logger
	WarnLogger  *log.Logger
	ErrorLogger *log.Logger
	DebugLogger *log.Logger
	Level       string
}

// NewLogger creates a new logger instance.
func NewLogger(filePath string, consoleEnabled bool) (*Logger, error) {
	var file *os.File
	var err error

	if filePath != "" {
		file, err = os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
		if err != nil {
			return nil, fmt.Errorf("failed to open log file: %v", err)
		}
	}

	logger := &Logger{
		InfoLogger:  log.New(file, "INFO: ", log.LstdFlags),
		WarnLogger:  log.New(file, "WARN: ", log.LstdFlags),
		ErrorLogger: log.New(file, "ERROR: ", log.LstdFlags),
		DebugLogger: log.New(file, "DEBUG: ", log.LstdFlags),
		Level:       "INFO", // Default level
	}

	// If console is enabled, also write to console
	if consoleEnabled {
		if file != nil {
			// Multi-writer to both file and console
			multiWriter := io.MultiWriter(file, os.Stdout)
			logger.InfoLogger.SetOutput(multiWriter)
			logger.WarnLogger.SetOutput(multiWriter)
			logger.ErrorLogger.SetOutput(multiWriter)
			logger.DebugLogger.SetOutput(multiWriter)
		} else {
			// Only console
			logger.InfoLogger.SetOutput(os.Stdout)
			logger.WarnLogger.SetOutput(os.Stdout)
			logger.ErrorLogger.SetOutput(os.Stdout)
			logger.DebugLogger.SetOutput(os.Stdout)
		}
	}

	return logger, nil
}

// SetLevel sets the logging level
func (l *Logger) SetLevel(level string) {
	l.Level = strings.ToUpper(level)
}

// shouldLog checks if a message at the given level should be logged
func (l *Logger) shouldLog(level string) bool {
	levels := map[string]int{
		"DEBUG": 0,
		"INFO":  1,
		"WARN":  2,
		"ERROR": 3,
	}

	currentLevel, exists := levels[l.Level]
	if !exists {
		currentLevel = 1 // Default to INFO
	}

	messageLevel, exists := levels[level]
	if !exists {
		return true // Log unknown levels
	}

	return messageLevel >= currentLevel
}

// Info logs an info message.
func (l *Logger) Info(args ...interface{}) {
	if l.shouldLog("INFO") {
		l.InfoLogger.Println(args...)
	}
}

// Warn logs a warning message.
func (l *Logger) Warn(args ...interface{}) {
	if l.shouldLog("WARN") {
		l.WarnLogger.Println(args...)
	}
}

// Error logs an error message.
func (l *Logger) Error(args ...interface{}) {
	if l.shouldLog("ERROR") {
		l.ErrorLogger.Println(args...)
	}
}

// Debug logs a debug message.
func (l *Logger) Debug(args ...interface{}) {
	if l.shouldLog("DEBUG") {
		l.DebugLogger.Println(args...)
	}
}
