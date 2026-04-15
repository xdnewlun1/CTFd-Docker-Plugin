CTFd.plugin.run((_CTFd) => {
    const $ = _CTFd.lib.$
    const md = _CTFd.lib.markdown()
    $(document).ready(function() {
        $.getJSON("/api/v1/docker", function(result) {
            $.each(result['data'], function(i, item) {
                $("#dockerimage_select").append($("<option />").val(item.name).text(item.name));
            });
            $("#dockerimage_select").val(DOCKER_IMAGE).change();
        });

        // Toggle between single image and compose modes
        $('input[name="docker_mode"]').on('change', function() {
            if (this.value === 'compose') {
                $('#single_image_group').hide();
                $('#compose_group').show();
                $('#dockerimage_select').removeAttr('required');
            } else {
                $('#single_image_group').show();
                $('#compose_group').hide();
                $('#dockerimage_select').attr('required', true);
            }
        });

        // If compose mode is active on load, ensure proper state
        if (COMPOSE_CONTENT) {
            $('#mode_compose').prop('checked', true).trigger('change');
        }
    });
});
