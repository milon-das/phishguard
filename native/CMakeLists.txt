cmake_minimum_required(VERSION 3.18)
project(ember_engine C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

add_library(ember_engine SHARED
    ember_engine.c
)

target_compile_options(ember_engine PRIVATE
    -O3
    -Wall
    -Wextra
    -Wno-unused-parameter
    -ffunction-sections
    -fdata-sections
)

# Link math library (log2, exp)
find_library(M_LIB m)
if(M_LIB)
    target_link_libraries(ember_engine PRIVATE ${M_LIB})
endif()
