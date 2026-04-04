"""
Memory Manager Module

This module provides high-level management for memory operations and interfaces with MemoryStore.
Licensed under MIT License.
Author: AhmedFakhry
Email: ahmedfakhry805@gmail.com
"""
from agents.memory.memory_store import MemoryStore


class MemoryManager:
    def __init__(self):
        self.store = MemoryStore()

    def add_memory(self, key, value):
        self.store.add(key, value)

    def update_memory(self, key, value):
        if key in self.store.memory:
            self.store.memory[key] = value
        else:
            raise KeyError(f"Memory key '{key}' not found.")

    def retrieve_memory(self, key):
        return self.store.get(key)

    def delete_memory(self, key):
        if key in self.store.memory:
            del self.store.memory[key]
        else:
            raise KeyError(f"Memory key '{key}' not found.")

    def query_memory(self, filter_fn=None):
        if filter_fn is None:
            return self.store.memory
        return {k: v for k, v in self.store.memory.items() if filter_fn(k, v)}

    def clear_memory(self):
        self.store.clear()

