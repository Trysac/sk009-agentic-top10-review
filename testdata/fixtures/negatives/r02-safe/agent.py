def store_clean(memory, raw_input: str) -> None:
    clean_data = sanitize(validate(raw_input))
    memory.save(clean_data)
