import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The dashboard is a client of the local engine API (default
  // http://localhost:8080); it has no server-side data of its own.
  reactStrictMode: true,
  // The Docker image builds a self-contained server; local `next start` keeps the default.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,
};

export default nextConfig;
