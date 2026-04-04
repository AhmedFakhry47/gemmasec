import unittest

from agents.action_parser import ActionParser


class TestActionParser(unittest.TestCase):

    def setUp(self):
        self.parser = ActionParser()

    def test_valid_file_write_command(self):
        llm_output = "Create a file called example.txt and write 'Hello, World!' to it."
        result = self.parser.parse(llm_output)
        expected = {
            "action_type": "file_write",
            "parameters": {
                "file_name": "example.txt",
                "content": "Hello, World!"
            }
        }
        self.assertEqual(result, expected)

    def test_valid_search_command(self):
        llm_output = "Search for the nearest coffee shop."
        result = self.parser.parse(llm_output)
        expected = {
            "action_type": "search",
            "parameters": {
                "query": "the nearest coffee shop"
            }
        }
        self.assertEqual(result, expected)

    def test_invalid_command(self):
        llm_output = "Do something random that makes no sense."
        with self.assertRaises(ValueError):
            self.parser.parse(llm_output)

if __name__ == "__main__":
    unittest.main()

