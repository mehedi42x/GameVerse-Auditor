#include <string>
// Clean fixture: no unsafe functions, no secrets.
std::string greet(const std::string& name) { return "Hello, " + name; }
int main() { return greet("GameVerse").empty() ? 1 : 0; }
