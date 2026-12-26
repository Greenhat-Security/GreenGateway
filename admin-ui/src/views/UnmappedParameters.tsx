import type { UnmappedParameter } from '../lib/unmappedParameters';

/**
 * The header and cookie parameters an API document declares for operations
 * that became tools. A tool sends none of them, so the person importing has
 * to hear it here: nothing else in the preview shows what was left out.
 */
export function UnmappedParameters({
  parameters,
  headingId,
  viaConnection = false,
}: {
  parameters: UnmappedParameter[];
  headingId: string;
  /**
   * A Connection adds its credential and its additional headers to every
   * call, so a header listed here may still reach the API that way.
   */
  viaConnection?: boolean;
}) {
  if (parameters.length === 0) {
    return null;
  }
  const required = parameters.filter((parameter) => parameter.required).length;
  return (
    <section className="alert warning unmapped-parameters" role="status" aria-labelledby={headingId}>
      <strong id={headingId}>
        {parameters.length === 1
          ? 'One parameter in the document gets no tool argument'
          : `${parameters.length} parameters in the document get no tool argument`}
      </strong>
      <p>
        A tool sends path and query parameters only. A header or cookie parameter gets no
        tool argument, so a caller cannot set it
        {required > 0
          ? `, and the document marks ${required === 1 ? 'one of these' : `${required} of these`} as required.`
          : '.'}{' '}
        {viaConnection
          ? 'A header reaches the API only when this Connection sends it, as its credential or as one of its additional headers. A call that lacks a required one is likely to be refused.'
          : 'These tools leave it out of the request, so the API is likely to refuse a call that needs one. A Connection can send a fixed header with every call.'}
      </p>
      <ul>
        {parameters.map((parameter) => (
          <li
            key={`${parameter.method}:${parameter.path_template}:${parameter.location}:${parameter.name}`}
          >
            <code>{parameter.tool_name}</code> ({parameter.method.toUpperCase()}{' '}
            {parameter.path_template}): {parameter.location} parameter{' '}
            <code>{parameter.name}</code>
            {parameter.required ? ', required' : ', optional'}
          </li>
        ))}
      </ul>
    </section>
  );
}
