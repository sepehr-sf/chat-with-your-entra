
import os
import json
from datetime import datetime
from zoneinfo import ZoneInfo

from dotenv import load_dotenv
from openai import OpenAI

# Load configuration
load_dotenv()

AZURE_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT")
API_KEY = os.getenv("AZURE_OPENAI_API_KEY")
DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT")

if not all([AZURE_ENDPOINT, API_KEY, DEPLOYMENT]):
    raise ValueError("Missing Azure OpenAI configuration in .env")

# Initialize Azure OpenAI client
client = OpenAI(
    api_key=API_KEY,
    base_url=f"{AZURE_ENDPOINT.rstrip('/')}/openai/v1/"
)

# --------------------------------------------------
# TOOL 1: Get current time in Berlin
# --------------------------------------------------

def get_current_time():
    """Retrieve the current date and time in Berlin."""

    current_time = datetime.now(ZoneInfo("Europe/Berlin"))

    return {
        "city": "Berlin",
        "date": current_time.strftime("%Y-%m-%d"),
        "time": current_time.strftime("%H:%M:%S"),
        "timezone": "Europe/Berlin"
    }


# --------------------------------------------------
# TOOL DEFINITIONS
# --------------------------------------------------

tools = [
    {
        "type": "function",
        "function": {
            "name": "get_current_time",
            "description": (
                "Get the actual current date and time "
                "in Berlin, Germany."
            ),
            "parameters": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False
            },
            "strict": True
        }
    }
]


# --------------------------------------------------
# TOOL EXECUTION
# --------------------------------------------------

def execute_tool(tool_name, arguments):

    if tool_name == "get_current_time":
        return get_current_time()

    return {"error": f"Unknown tool: {tool_name}"}


# --------------------------------------------------
# CHAT APPLICATION
# --------------------------------------------------

messages = [
    {
        "role": "system",
        "content": """
        You are a helpful AI assistant with access to tools.

        You can use the get_current_time tool to retrieve
        the actual current date and time in Berlin.

        When the user asks about the current time or date
        in Berlin, use the tool instead of guessing.

        Always explain the result clearly.
        """
    }
]

print("=" * 55)
print("          CHAT WITH ENTRA - AI AGENT")
print("          Powered by Azure OpenAI GPT-4o")
print("=" * 55)
print("Available tool: get_current_time")
print("Type 'exit' to end the conversation.\n")


while True:

    user_input = input("You: ").strip()

    if user_input.lower() == "exit":
        print("Agent session ended.")
        break

    if not user_input:
        continue

    messages.append({
        "role": "user",
        "content": user_input
    })

    try:

        response = client.chat.completions.create(
            model=DEPLOYMENT,
            messages=messages,
            tools=tools,
            tool_choice="auto",
            temperature=0.7
        )

        assistant_message = response.choices[0].message

        # Check whether GPT-4o requested a tool
        if assistant_message.tool_calls:

            print("\n[Agent] GPT-4o requested a tool.")

            messages.append(
                assistant_message.model_dump(exclude_none=True)
            )

            for tool_call in assistant_message.tool_calls:

                tool_name = tool_call.function.name

                arguments = json.loads(
                    tool_call.function.arguments
                )

                print(f"[Tool] Executing: {tool_name}")

                result = execute_tool(tool_name, arguments)

                print(f"[Tool] Result: {result}")

                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call.id,
                    "content": json.dumps(result)
                })

            # Send tool result back to GPT-4o
            response = client.chat.completions.create(
                model=DEPLOYMENT,
                messages=messages,
                tools=tools,
                tool_choice="auto",
                temperature=0.7
            )

            assistant_message = response.choices[0].message

        answer = assistant_message.content or ""

        messages.append({
            "role": "assistant",
            "content": answer
        })

        print(f"\nAgent: {answer}\n")

    except Exception as error:
        print(f"\nError: {error}\n")
