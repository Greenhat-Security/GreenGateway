/** A parameter a generated tool cannot send: the API document declares it in a header or a cookie. */
export type UnmappedParameter = {
  method: string;
  path_template: string;
  tool_name: string;
  name: string;
  location: string;
  required: boolean;
};

/** Reads the list from a preview body; a gateway older than the report sends none. */
export function projectUnmappedParameters(value: unknown): UnmappedParameter[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.slice(0, 256).flatMap((item) => {
    if (typeof item !== 'object' || item === null) return [];
    const source = item as Record<string, unknown>;
    if (
      typeof source.method !== 'string' ||
      typeof source.path_template !== 'string' ||
      typeof source.tool_name !== 'string' ||
      typeof source.name !== 'string' ||
      typeof source.location !== 'string' ||
      typeof source.required !== 'boolean'
    ) {
      return [];
    }
    return [
      {
        method: source.method,
        path_template: source.path_template,
        tool_name: source.tool_name,
        name: source.name,
        location: source.location,
        required: source.required,
      },
    ];
  });
}
