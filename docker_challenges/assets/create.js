CTFd.plugin.run((_CTFd) => {
    const $ = _CTFd.lib.$
    const md = _CTFd.lib.markdown()
    $('a[href="#new-desc-preview"]').on('shown.bs.tab', function (event) {
        if (event.target.hash == '#new-desc-preview') {
            var editor_value = $('#new-desc-editor').val();
            $(event.target.hash).html(
                md.render(editor_value)
            );
        }
    });
    $(document).ready(function(){
    $('[data-toggle="tooltip"]').tooltip();
    $.getJSON("/api/v1/docker", function(result){
        $.each(result['data'], function(i, item){
            if (item.name == 'Error in Docker Config!') {
                document.docker_form.dockerimage_select.disabled = true;
                $("label[for='DockerImage']").text('Docker Image ' + item.name)
            }
            else {
                $("#dockerimage_select").append($("<option />").val(item.name).text(item.name));
            }
        });
    });

    // Toggle between single image and compose modes
    $('input[name="docker_mode"]').on('change', function() {
        if (this.value === 'compose') {
            $('#single_image_group').hide();
            $('#compose_group').show();
            $('#dockerimage_select').removeAttr('required');
            // Set a placeholder docker_image for compose challenges
            if (!$('#dockerimage_select').val()) {
                $('#dockerimage_select').prepend($('<option>', {value: 'compose', text: 'compose'}));
                $('#dockerimage_select').val('compose');
            }
        } else {
            $('#single_image_group').show();
            $('#compose_group').hide();
            $('#dockerimage_select').attr('required', true);
            $('#compose_content').val('');
        }
    });
});
});
