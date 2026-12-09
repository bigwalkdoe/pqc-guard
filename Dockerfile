# Build stage
FROM rust:1.90-slim AS builder
WORKDIR /app
COPY . .
RUN cargo build --release --features dashboard

# Runtime stage
FROM rust:1.90-slim
COPY --from=builder /app/target/release/pqc-guard-dashboard /usr/local/bin/
EXPOSE 8080
CMD ["pqc-guard-dashboard", "--bind", "0.0.0.0:8080", "--db", "/data/pqc.db"]
