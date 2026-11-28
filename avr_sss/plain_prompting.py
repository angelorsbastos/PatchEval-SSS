import difflib
import json
import os
import re
import subprocess
import sys
import textwrap
import time
from dotenv import load_dotenv
from openai import OpenAI

# initializing llm client
load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))
BASE_URL = os.environ["AZURE_OPENAI_ENDPOINT"] + "/openai/v1/"
client = OpenAI(base_url=BASE_URL, api_key=os.environ["AZURE_OPENAI_API_KEY"])
model = os.environ["AZURE_OPENAI_DEPLOYMENT"]

dataset_path = sys.argv[1]
output_path = sys.argv[2]
cve_ids = sys.argv[3:]

PROMPT = """Fix the vulnerability in this {prog_lang} code. It is spread over {count} function(s).
CVE description: {description}
CWE:
{cwe}

{functions}

Only change these functions. Return every function listed above, fixed or unchanged, as a JSON object in this format:
{{"functions": [{{"id": "<function id>", "patch": "<complete fixed function>"}}]}}"""

FUNCTION = """### Function {id}
File: {path}
```
{code}
```"""

#reads the cves
with open(dataset_path) as f:
    dataset = json.load(f)


def parse_answer(answer):
    """return function id with model patch"""
    if not answer:  # model returned no content
        return {}
    try:
        data = json.loads(answer)
    except json.JSONDecodeError:
        # fallback if the model wrapped the json in ```json ... ```
        match = re.search(r"```(?:json)?\s*\n(.*?)```", answer, re.DOTALL)
        if not match:
            return {}
        try:
            data = json.loads(match.group(1))
        except json.JSONDecodeError:
            return {}
    items = data.get("functions", []) if isinstance(data, dict) else data
    return {item["id"]: item["patch"] for item in items if isinstance(item, dict) and "id" in item and isinstance(item.get("patch"), str)}


def read_file_from_container(case, path):
    """gets the original file from the cve container using podman with file path"""
    repo_name = case["repo"].split("/")[-1]
    result = subprocess.run(["podman", "run", "--rm", case["image_url"], "cat", f"/workspace/{repo_name}/{path}"], capture_output=True)
    if result.returncode != 0:
        return None
    try:
        return result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return None


cases = [case for case in dataset if case["cve_id"] in cve_ids]
results = []
for case in cases:
    warnings = []
    functions = case["vul_func"]

    #fill the prompt
    cwe = "\n".join(f"- {cwe_id} ({info['name']}): {info['description']}" for cwe_id, info in case["cwe_info"].items())
    function_text = "\n\n".join(FUNCTION.format(id=fn["id"], path=fn["file_path"], code=fn["snippet"]) for fn in functions)
    prompt = PROMPT.format(prog_lang=case["programming_language"], count=len(functions), description=case["cve_description"], cwe=cwe, functions=function_text)

    #calling the model with json response
    start_time = time.time()
    try:
        response = client.chat.completions.create(model=model, messages=[{"role": "user", "content": prompt}], response_format={"type": "json_object"})
    except Exception as e:
        #save the cve with an empty patch and go to the next one
        print(case["cve_id"], "  WARNING: api call failed:", e)
        results.append({"cve": case["cve_id"], "fix_patch": "", "seconds": round(time.time() - start_time, 1), "tokens": None, "num_functions": len(functions), "warnings": [f"api call failed: {e}"], "answer": None})
        with open(output_path, "w") as f:
            json.dump(results, f, indent=2)
        continue
    answer = response.choices[0].message.content
    seconds = round(time.time() - start_time, 1)
    tokens = {"input": response.usage.prompt_tokens, "output": response.usage.completion_tokens}

    #parsing the response to extract function level patches
    parsed_output = parse_answer(answer)
    if not parsed_output:
        warnings.append("could not parse the reply as json")
    for fn in functions:
        if fn["id"] not in parsed_output:
            warnings.append(f"no fix returned for {fn['id']}")

    #grouping the functions by file
    vul_files = {}
    for fn in functions:
        if fn["id"] in parsed_output:
            vul_files.setdefault(fn["file_path"].removeprefix("./"), []).append(fn)

    patch = ""
    for path, file_functions in vul_files.items():
        original_file = read_file_from_container(case, path)
        if original_file is None:
            warnings.append(f"could not read {path} from the container (podman failed or file is not utf-8)")
            continue

        #uses the same line endings as the file
        line_ending = "\r\n" if "\r\n" in original_file else "\n"

        fixed_file = original_file
        for fn in file_functions:
            #use the indent of this function's first line
            first_line = fn["snippet"].splitlines()[0]
            indent = first_line[:len(first_line) - len(first_line.lstrip())]
            fixed_function = textwrap.indent(textwrap.dedent(parsed_output[fn["id"]]), indent)

            old_function = fn["snippet"].rstrip("\n").replace("\n", line_ending)
            new_function = fixed_function.rstrip("\n").replace("\n", line_ending)

            #puts the fixed function into the file
            if old_function not in fixed_file:
                warnings.append(f"original code of {fn['id']} not found in {path}")
                continue
            fixed_file = fixed_file.replace(old_function, new_function, 1)

        #compiling patches
        if fixed_file != original_file:
            differences = difflib.unified_diff(original_file.splitlines(keepends=True), fixed_file.splitlines(keepends=True), fromfile="a/" + path, tofile="b/" + path)
            patch += f"diff --git a/{path} b/{path}\n" + "".join(differences)

    if not patch:
        warnings.append("empty patch")

    #save everything for the cve
    print(case["cve_id"], seconds, "s", tokens, f"{len(parsed_output)}/{len(functions)} functions")
    for warning in warnings:
        print("  WARNING:", warning)
    results.append({"cve": case["cve_id"], "fix_patch": patch, "seconds": seconds, "tokens": tokens, "num_functions": len(functions), "warnings": warnings, "answer": answer})

    #writes the results after every cve
    with open(output_path, "w") as f:
        json.dump(results, f, indent=2)
