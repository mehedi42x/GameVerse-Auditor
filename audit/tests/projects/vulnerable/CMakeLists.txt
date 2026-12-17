cmake_minimum_required(VERSION 3.20)
project(vulnerable_fixture CXX)
file(DOWNLOAD https://example.com/deps.zip deps.zip)
add_executable(vulnerable_fixture main.cpp)
