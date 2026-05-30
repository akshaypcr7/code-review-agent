.PHONY: install run eval chat clean

install:
	pip install -r requirements.txt

run: eval

eval:
	@echo "Running adversarial evaluation harness (20 prompts × 2 system prompts)..."
	python eval/harness.py

chat:
	@echo "Starting interactive agent..."
	python main.py

clean:
	rm -f data/code_store.db data/scan_ledger.db data/doc_usage.db data/eval_results.json
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
