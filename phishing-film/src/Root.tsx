import { Composition } from "remotion";
import { HowItWorks } from "./HowItWorks";
import { Welcome } from "./Welcome";
import { FPS, TOTAL } from "./timeline";
import { WELCOME_TOTAL } from "./welcomeTimeline";

export const Root: React.FC = () => (
  <>
    <Composition id="Welcome" component={Welcome} durationInFrames={WELCOME_TOTAL} fps={FPS} width={1280} height={720} />
    <Composition id="HowItWorks" component={HowItWorks} durationInFrames={TOTAL} fps={FPS} width={1280} height={720} />
  </>
);
