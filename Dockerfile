FROM python:3.12-slim
WORKDIR /opt/lab
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 lab
USER 10001:10001
ENTRYPOINT ["prompt-injection-lab"]
CMD ["prompt", "src/prompt_injection_lab/samples/benign_tool_response.json"]
