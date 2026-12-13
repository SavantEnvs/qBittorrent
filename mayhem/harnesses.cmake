# Fuzz harness targets, added to upstream's own CMake project without editing it:
# build.sh passes -DCMAKE_PROJECT_qBittorrent_INCLUDE=mayhem/fuzz-project-include.cmake, which
# defers this file to the end of the top-level CMakeLists.txt, when qbt_base exists.
set(QBT_FUZZ_HARNESSES
    fuzz_http_request_parser
    fuzz_torrent_load
    fuzz_magnet_parse
    fuzz_rss_parser
    fuzz_geoip
    fuzz_ipfilter
    fuzz_tracker
    fuzz_string_parsers
    fuzz_rss_rule
)
set(QBT_FUZZ_DIR "${CMAKE_SOURCE_DIR}/mayhem")
foreach(h IN LISTS QBT_FUZZ_HARNESSES)
    add_executable(${h} "${QBT_FUZZ_DIR}/harnesses/${h}.cpp")
    target_include_directories(${h} PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_link_libraries(${h} PRIVATE qbt_base "${QBT_LSAN_OFF_OBJ}")
    target_link_options(${h} PRIVATE ${QBT_FUZZ_ENGINE})

    add_executable(${h}-standalone "${QBT_FUZZ_DIR}/harnesses/${h}.cpp")
    target_include_directories(${h}-standalone PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_link_libraries(${h}-standalone PRIVATE qbt_base "${QBT_STANDALONE_MAIN_OBJ}" "${QBT_LSAN_OFF_OBJ}")
endforeach()
