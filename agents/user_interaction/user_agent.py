from agents.task_understanding.task_agent import TaskAgent


class UserAgent:
    def __init__(self):
        """Initialize the user interaction agent."""
        self.task_agent = TaskAgent()

    def interact(self):
        """Handle user interaction by processing inputs and providing meaningful outputs."""
        print("UserAgent: Ready to assist you. Type 'exit' or 'quit' to end.")
        while True:
            user_command = input("You: ")
            if user_command.lower() in ["exit", "quit"]:
                print("UserAgent: Goodbye!")
                break

            # Delegate to TaskAgent
            try:
                interpreted_task = self.task_agent.interpret_task(user_command)
                if interpreted_task["task_type"] == "unknown":
                    print("UserAgent: Sorry, I couldn't understand your request.")
                else:
                    print(f"UserAgent: Interpreted task as {interpreted_task['task_type']}. Details: {interpreted_task['details']}")
            except Exception as e:
                print(f"UserAgent: An error occurred while processing your command. Error: {e}")

