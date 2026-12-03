def run_bounded(agent, max_iterations: int = 10) -> None:
    steps = 0
    while True:
        if steps >= max_iterations:
            break
        agent.step()
        steps += 1
