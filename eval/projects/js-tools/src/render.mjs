// template() here compiles text that comes from the command line.
import template from "lodash/template";

export function render(source, data) {
  return template(source)(data);
}
