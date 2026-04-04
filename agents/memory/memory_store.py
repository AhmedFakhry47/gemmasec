"""
Memory Store Module

This module provides functionality for managing memory storage for the agent.
Licensed under MIT License.
Author: AhmedFakhry
Email: ahmedfakhry805@gmail.com
"""

class MemoryStore:
    def __init__(self):
        self.memory = {}

    def add(self, key, value):
        self.memory[key] = value

    def update(self, key, value):
        if key in self.memory:
            self.memory[key] = value
        else:
            raise KeyError(f"Key '{key}' not found in memory.")

    def get(self, key):
        return self.memory.get(key)

    def delete(self, key):
        if key in self.memory:
            del self.memory[key]
        else:
            raise KeyError(f"Key '{key}' not found in memory.")

    def list_keys(self):
        return list(self.memory.keys())

    def clear(self):
        self.memory.clear()

