cmake_minimum_required(VERSION 3.15)
project(probe C)
add_executable(probe probe.c)
target_link_libraries(probe secur32 crypt32 ws2_32)
