// A message's HTML. It is somebody else's page, so it stays in a sandboxed
// frame without scripts and of another origin, which also means that the app
// cannot measure it. Browsers that can (`frame-sizing`) make the frame as
// high as the message, and the reader scrolls as one; in the others the frame
// fills the pane and scrolls by itself. Either way it has an edge: what is
// inside is the sender's, and only what is outside is the app's.
import { useEffect, useLayoutEffect, useRef, useState } from 'react';

const fits = () => typeof CSS !== 'undefined' && CSS.supports('frame-sizing', 'content-height');

/** The page's permission to tell its height, without which the browser does not. */
const consent = () => `<meta name="responsive-embedded-sizing" content="allow-origins=${window.location.origin}">`;

export function MessageFrame({ html, title }: { html: string; title: string }) {
  const [fitted] = useState(fits);
  const box = useRef<HTMLDivElement>(null);
  /** The height is asked for once, when the page loads: at another width it is loaded again. */
  const [load, setLoad] = useState(0);
  const [height, setHeight] = useState(0);
  const loaded = useRef(false);

  useLayoutEffect(() => { loaded.current = false; }, [html, load]);
  useEffect(() => {
    const element = box.current;
    if (!fitted || !element) return;
    let width = element.clientWidth;
    let timer = 0;
    const observer = new ResizeObserver(() => {
      if (element.clientWidth === width || !element.clientWidth) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        width = element.clientWidth;
        // Until the page is back the pane keeps its height, and so its place.
        if (loaded.current) setHeight(element.offsetHeight);
        setLoad((count) => count + 1);
      }, 150);
    });
    observer.observe(element);
    return () => { observer.disconnect(); window.clearTimeout(timer); };
  }, [fitted]);

  return (
    <div className={`sheet ${fitted ? 'fitted' : 'filling'}`} ref={box} style={height ? { minHeight: height } : undefined}>
      <iframe key={load} title={title} sandbox="allow-popups allow-popups-to-escape-sandbox"
        srcDoc={fitted ? html.replace('<head>', `<head>${consent()}`) : html} onLoad={() => { loaded.current = true; setHeight(0); }} />
    </div>
  );
}

/** A message without HTML, on a sheet like the others. */
export function TextMessage({ text }: { text: string }) {
  return <pre className="sheet text-message">{text}</pre>;
}
