cmake_minimum_required(VERSION 3.16)
project(megohttp_consumer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Consume the INSTALLED package, not the source tree (S1.9-04).
find_package(MegoHttp REQUIRED)

add_executable(consumer main.cpp)
target_link_libraries(consumer PRIVATE MegoHttp::megohttp)

# Deploy only the runtime belonging to the selected package.
if(WIN32 AND MegoHttp_RUNTIME_DIR)
    file(GLOB _meme_dll "${MegoHttp_RUNTIME_DIR}/*meme_string.dll")
    foreach(_dll IN LISTS _meme_dll)
        if(EXISTS "${_dll}")
            add_custom_command(TARGET consumer POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${_dll}" "$<TARGET_FILE_DIR:consumer>")
            break()
        endif()
    endforeach()
endif()
