import { Composition } from "remotion";
import { HowItWorks } from "./HowItWorks";
import { FPS, TOTAL } from "./timeline";

export const Root: React.FC = () => (
  <>
    <Composition id="HowItWorks" component={HowItWorks} durationInFrames={TOTAL} fps={FPS} width={1280} height={720} />
  </>
);
