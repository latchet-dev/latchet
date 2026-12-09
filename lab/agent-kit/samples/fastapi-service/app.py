"""A small task service; the agent-kit fixture starts from this file."""

from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="tasks", version="1.0")

TASKS: list[dict[str, Any]] = [
    {"id": 1, "title": "write the fixture", "done": True},
    {"id": 2, "title": "integrate the network", "done": False},
]


class NewTask(BaseModel):
    title: str


@app.get("/health")
def health() -> dict[str, Any]:
    return {"ok": True, "service": "fastapi-service"}


@app.get("/tasks")
def list_tasks() -> list[dict[str, Any]]:
    return TASKS


@app.post("/tasks", status_code=201)
def add_task(task: NewTask) -> dict[str, Any]:
    if not task.title.strip():
        raise HTTPException(status_code=400, detail="a task needs a title")
    created = {"id": len(TASKS) + 1, "title": task.title.strip(), "done": False}
    TASKS.append(created)
    return created
