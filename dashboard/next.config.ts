import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // The dashboard is a client of the local engine API (default
  // http://localhost:8080); it has no server-side data of its own.
  reactStrictMode: true,
};

export default nextConfig;
