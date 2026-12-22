"""A separate deterministic reviewer for the synthetic pilot. No provider or tool access."""
import json
import sys


def review(proposal):
    if set(proposal) != {"source", "sample", "operation", "intent", "copy", "variants", "audience"}:
        return "REJECTED"
    permitted = {"app_store_connect", "google_play_console"}
    ok = (
        proposal["source"] in permitted
        and type(proposal["sample"]) is int and proposal["sample"] > 0
        and proposal["operation"] == "compare-windows"
        and proposal["intent"] == "draft-only"
        and proposal["copy"] == "Compare two store descriptions using a second reporting window."
        and proposal["variants"] == [
            "Explore logic games together with SMARTon.",
            "Discover logic puzzles with your child, one activity at a time."
        ]
        and proposal["audience"] == "parents"
    )
    return "A15_PASS" if ok else "REJECTED"


if __name__ == "__main__":
    print(review(json.load(sys.stdin)))
