import { Suspense } from "react";
import { ControlRoom } from "@/components/ControlRoom";

export default function Page() {
  return (
    <Suspense>
      <ControlRoom />
    </Suspense>
  );
}
