import type { UnmappedParameter } from '../lib/unmappedParameters';

/**
 * The header and cookie parameters an API document declares for operations
 * that became tools. A tool sends none of them, so the person importing has
 * to hear it here: nothing else in the preview shows what was left out.
 */
export function UnmappedParameters({
  parameters,
  headingId,
}: {
  parameters: UnmappedParameter[];
  headingId: string;
}) {
  if (parameters.length === 0) {
    return null;
  }
  const required = parameters.filter((parameter) => parameter.required).length;
  return (
    <section className="alert warning unmapped-parameters" role="status" aria-labelledby={headingId}>
      <strong id={headingId}>
        {parameters.length === 1
          ? 'One parameter in the document is not sent by its tool'
          : `${parameters.length} parameters in the document are not sent by their tools`}
      </strong>
      <p>
        A tool sends path and query parameters only. A header or cookie parameter gets no
        tool argument and is left out of the request to the API
        {required > 0
          ? `, and the document marks ${required === 1 ? 'one of these' : `${required} of these`} as required, so the API is likely to refuse ${required === 1 ? 'that call' : 'those calls'}.`
          : '.'}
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
