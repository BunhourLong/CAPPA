declare const value: string;

export function Unsafe() {
  // ruleid: no-raw-html-sink
  return <div dangerouslySetInnerHTML={{ __html: value }} />;
}

export function UnsafeWithChildren() {
  // ruleid: no-raw-html-sink
  return <div className="x" dangerouslySetInnerHTML={{ __html: value }}></div>;
}

export function Safe() {
  // ok: no-raw-html-sink
  return <div>{value}</div>;
}

export function MentionsTheNameOnly() {
  // dangerouslySetInnerHTML in a comment is harmless.
  // ok: no-raw-html-sink
  return <p title="dangerouslySetInnerHTML">Avoid dangerouslySetInnerHTML.</p>;
}
