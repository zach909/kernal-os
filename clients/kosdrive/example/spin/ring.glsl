#version 300 es
precision highp float;
uniform vec2 size;
uniform float time;
out vec4 color;

mat2 turn(float a) { return mat2(cos(a), -sin(a), sin(a), cos(a)); }

float ring(vec3 p) {
  p.xz *= turn(time * 0.7);
  p.xy *= turn(time * 0.4);
  return length(vec2(length(p.xz) - 1.0, p.y)) - 0.35;
}

void main() {
  vec2 at = (gl_FragCoord.xy * 2.0 - size) / min(size.x, size.y);
  vec3 eye = vec3(0, 0, -3.2), ray = normalize(vec3(at, 1.8));
  float far = 0.0;
  for (int i = 0; i < 80; i++) {
    float d = ring(eye + ray * far);
    far += d;
    if (d < 0.001 || far > 8.0) break;
  }
  color = vec4(0.043, 0.059, 0.102, 1);
  if (far < 8.0) {
    vec3 p = eye + ray * far;
    vec2 e = vec2(0.001, 0);
    vec3 n = normalize(vec3(ring(p + e.xyy), ring(p + e.yxy), ring(p + e.yyx)) - ring(p));
    float light = max(dot(n, normalize(vec3(0.6, 0.8, -0.7))), 0.0);
    color = vec4(mix(vec3(0.10, 0.16, 0.42), vec3(0.45, 0.85, 1.0), light), 1);
  }
}
