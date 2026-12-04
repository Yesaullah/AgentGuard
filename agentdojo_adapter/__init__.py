"""AgentDojo adapter (ARCHITECTURE §10.5, D-93).

Attaches the guard (`guard/`, unchanged) to AgentDojo's tool-execution step. This is the only
package that imports `agentdojo`. It imports `guard.*` and `env.workspace.FileMeta` from the
repository and nothing else from `env/`, and it never calls `FunctionsRuntime.run_function`
(tests/test_agentdojo_imports.py).
"""
